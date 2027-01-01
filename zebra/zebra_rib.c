// SPDX-License-Identifier: GPL-2.0-or-later
/* Routing Information Base.
 * Copyright (C) 1997, 98, 99, 2001 Kunihiro Ishiguro
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "command.h"
#include "if.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "mpls.h"
#include "nexthop.h"
#include "prefix.h"
#include "prefix.h"
#include "sockunion.h"
#include "srcdest_table.h"
#include "table.h"
#include "frrevent.h"
#include "vrf.h"
#include "workqueue.h"
#include "nexthop_group_private.h"
#include "frr_pthread.h"
#include "printfrr.h"
#include "frrscript.h"
#include "frrdistance.h"
#include "lib/darr.h"
#include "lib/termtable.h"

#include "zebra/zebra_router.h"
#include "zebra/connected.h"
#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/redistribute.h"
#include "zebra/rib.h"
#include "zebra/rt.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_rib_update.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vown_wire.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_trace.h"
#include "zebra/zebra_evpn_es_word.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_consumer_wire.h"
#include "zebra/zebra_evpn_way.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_script.h"
#include "zebra/zebra_tc.h"
#include "zebra/zserv.h"

DEFINE_MGROUP(ZEBRA, "zebra");

DEFINE_MTYPE(ZEBRA, RE,       "Route Entry");
DEFINE_MTYPE_STATIC(ZEBRA, RIB_DEST, "RIB destination");
DEFINE_MTYPE_STATIC(ZEBRA, WQ_WRAPPER, "WQ wrapper");
DEFINE_MTYPE_STATIC(ZEBRA, EVPN_LOOK, "EVPN look at routes");

/*
 * Event, list, and mutex for delivery of dataplane results
 */
static pthread_mutex_t dplane_mutex;
static struct event *t_dplane;
static struct dplane_ctx_list_head rib_dplane_q;
static _Atomic uint32_t rib_dplane_q_max;
#ifdef DEV_BUILD
static _Atomic bool dplane_results_plugged;
#endif


/*
 * Meta Q's specific names
 *
 * If you add something here ensure that you
 * change MQ_SIZE as well over in rib.h
 */
enum meta_queue_indexes {
	META_QUEUE_NHG,
	META_QUEUE_EVPN,
	META_QUEUE_EARLY_ROUTE,
	META_QUEUE_EARLY_LABEL,
	META_QUEUE_CONNECTED,
	META_QUEUE_KERNEL,
	META_QUEUE_STATIC,
	META_QUEUE_NOTBGP,
	META_QUEUE_BGP,
	META_QUEUE_OTHER,
	META_QUEUE_GR_RUN,
	META_QUEUE_FINISHED_STARTUP,
};

/* Each route type's string and default distance value. */
static const struct {
	int key;
	uint8_t distance;
	enum meta_queue_indexes meta_q_map;
} route_info[ZEBRA_ROUTE_MAX] = {
	[ZEBRA_ROUTE_NHG] =
		{ZEBRA_ROUTE_NHG,
		 ZEBRA_MAX_DISTANCE_DEFAULT /* Unneeded for nhg's */,
		 META_QUEUE_NHG},
	[ZEBRA_ROUTE_SYSTEM] = {ZEBRA_ROUTE_SYSTEM,
				ZEBRA_KERNEL_DISTANCE_DEFAULT,
				META_QUEUE_KERNEL},
	[ZEBRA_ROUTE_KERNEL] = {ZEBRA_ROUTE_KERNEL,
				ZEBRA_KERNEL_DISTANCE_DEFAULT,
				META_QUEUE_KERNEL},
	[ZEBRA_ROUTE_CONNECT] = {ZEBRA_ROUTE_CONNECT,
				 ZEBRA_CONNECT_DISTANCE_DEFAULT,
				 META_QUEUE_CONNECTED},
	[ZEBRA_ROUTE_LOCAL] = {ZEBRA_ROUTE_LOCAL,
			       ZEBRA_CONNECT_DISTANCE_DEFAULT,
			       META_QUEUE_CONNECTED},
	[ZEBRA_ROUTE_STATIC] = {ZEBRA_ROUTE_STATIC,
				ZEBRA_STATIC_DISTANCE_DEFAULT,
				META_QUEUE_STATIC},
	[ZEBRA_ROUTE_OSPF] = {ZEBRA_ROUTE_OSPF, ZEBRA_OSPF_DISTANCE_DEFAULT,
			      META_QUEUE_NOTBGP},
	[ZEBRA_ROUTE_OSPF6] = {ZEBRA_ROUTE_OSPF6, ZEBRA_OSPF6_DISTANCE_DEFAULT,
			       META_QUEUE_NOTBGP},
	[ZEBRA_ROUTE_ISIS] = {ZEBRA_ROUTE_ISIS, ZEBRA_ISIS_DISTANCE_DEFAULT,
			      META_QUEUE_NOTBGP},
	[ZEBRA_ROUTE_BGP] = {ZEBRA_ROUTE_BGP,
			     ZEBRA_EBGP_DISTANCE_DEFAULT /* IBGP is 200. */,
			     META_QUEUE_BGP},
	[ZEBRA_ROUTE_PIM] = {ZEBRA_ROUTE_PIM, ZEBRA_MAX_DISTANCE_DEFAULT,
			     META_QUEUE_OTHER},
	[ZEBRA_ROUTE_HSLS] = {ZEBRA_ROUTE_HSLS, ZEBRA_MAX_DISTANCE_DEFAULT,
			      META_QUEUE_OTHER},
	[ZEBRA_ROUTE_OLSR] = {ZEBRA_ROUTE_OLSR, ZEBRA_MAX_DISTANCE_DEFAULT,
			      META_QUEUE_OTHER},
	[ZEBRA_ROUTE_TABLE] = {ZEBRA_ROUTE_TABLE, ZEBRA_TABLE_DISTANCE_DEFAULT, META_QUEUE_STATIC},
	[ZEBRA_ROUTE_TABLE_DIRECT] = {ZEBRA_ROUTE_TABLE_DIRECT, ZEBRA_TABLEDIRECT_DISTANCE_DEFAULT, META_QUEUE_STATIC},
	[ZEBRA_ROUTE_LDP] = {ZEBRA_ROUTE_LDP, ZEBRA_LDP_DISTANCE_DEFAULT,
			     META_QUEUE_OTHER},
	[ZEBRA_ROUTE_SHARP] = {ZEBRA_ROUTE_SHARP, ZEBRA_SHARP_DISTANCE_DEFAULT,
			       META_QUEUE_OTHER},
	[ZEBRA_ROUTE_PBR] = {ZEBRA_ROUTE_PBR, ZEBRA_PBR_DISTANCE_DEFAULT,
			     META_QUEUE_OTHER},
	[ZEBRA_ROUTE_BFD] = {ZEBRA_ROUTE_BFD, ZEBRA_MAX_DISTANCE_DEFAULT,
			     META_QUEUE_OTHER},
	[ZEBRA_ROUTE_OPENFABRIC] = {ZEBRA_ROUTE_OPENFABRIC,
				    ZEBRA_OPENFABRIC_DISTANCE_DEFAULT,
				    META_QUEUE_NOTBGP},
	[ZEBRA_ROUTE_VRRP] = {ZEBRA_ROUTE_VRRP, ZEBRA_MAX_DISTANCE_DEFAULT,
			      META_QUEUE_OTHER},
	[ZEBRA_ROUTE_SRTE] = {ZEBRA_ROUTE_SRTE, ZEBRA_MAX_DISTANCE_DEFAULT,
			      META_QUEUE_OTHER},
	[ZEBRA_ROUTE_ALL] = {ZEBRA_ROUTE_ALL, ZEBRA_MAX_DISTANCE_DEFAULT,
			     META_QUEUE_OTHER},
	/* Any new route type added to zebra, should be mirrored here */

	/* no entry/default: 150 */
};

/* Wrapper struct for nhg workqueue items; a 'ctx' is an incoming update
 * from the OS, and an 'nhe' is a nhe update.
 */
struct wq_nhg_wrapper {
	int type;
	union {
		struct nhg_ctx *ctx;
		struct nhg_hash_entry *nhe;
	} u;
	bool deletion;
};

#define WQ_NHG_WRAPPER_TYPE_CTX  0x01
#define WQ_NHG_WRAPPER_TYPE_NHG  0x02

/* What an item of the EVPN subqueue is. */
enum wq_evpn_type {
	WQ_EVPN_WRAPPER_TYPE_VRFROUTE,
	WQ_EVPN_WRAPPER_TYPE_REM_ES,
	WQ_EVPN_WRAPPER_TYPE_REM_MACIP,
	WQ_EVPN_WRAPPER_TYPE_REM_VTEP,
	WQ_EVPN_WRAPPER_TYPE_NEXT_HOP,
	/* zebra's own: a look at the routes that name the tenant vrf_id (struct evpn_look) */
	WQ_EVPN_WRAPPER_TYPE_LOOK,
	/* every tracked next hop is looked at: the kernel goes by other members of a group */
	WQ_EVPN_WRAPPER_TYPE_NHT,
	WQ_EVPN_WRAPPER_TYPE_REMOTE_END,
	WQ_EVPN_WRAPPER_TYPE_ES_WORD,
	WQ_EVPN_WRAPPER_TYPE_ES_ROLE,
	WQ_EVPN_WRAPPER_TYPE_ES_PORT,
};

/* Wrapper structs for evpn/vxlan workqueue items. */
struct wq_evpn_wrapper {
	enum wq_evpn_type type;
	bool add_p;
	vrf_id_t vrf_id;
	uint32_t flags; /* of a remote MAC/IP route or a VTEP of a segment */
	uint8_t arp_nd; /* ZEBRA_MACIP_ARP_ND_* of a remote MAC/IP route */
	uint32_t seq;
	esi_t esi;
	vni_t vni;
	struct ipaddr ip;
	struct ethaddr macaddr;
	struct prefix prefix;
	struct ipaddr vtep_ip;
	struct ipaddr peer_vtep; /* of a remote MAC/IP route, also on an ES */
	/* the RIB table of the route to prefix (NEXT_HOP) */
	vrf_id_t rib_vrf_id;
	uint32_t rib_table_id;
	/*
	 * What bgpd told of an instance: the VNI above and the incarnation of
	 * the instance the message named.
	 */
	uint64_t incarnation;
	/* and zebra_vxlan_l3vni_tenancy() then, of a next hop (VRFROUTE) */
	uint64_t tenancy;
	/* and zebra_evpn_publication() then, of what it adds to an L2 instance */
	uint32_t publication;
	/* zebra_evpn_selection_number() when it was queued */
	uint64_t selection;
	/* the number of the session that said it, RIB_SESSION_KERNEL for NEXT_HOP */
	uint32_t session;
	/* of ES_WORD, it ends with the entry */
	struct evpn_es_word word;
	/* of ES_ROLE (lib/evpn_df_word.h) */
	uint64_t df_number;
	enum evpn_df_word df_word;
	uint32_t df_count;
	/* of ES_PORT */
	struct zapi_evpn_es_port es_port;
};

/* The words ES_ROLE and ES_PORT that wait, a darr by session. */
struct evpn_df_waiting {
	uint32_t session;
	unsigned int count;
};

static struct evpn_df_waiting *evpn_df_waiting;

static unsigned int evpn_df_waiting_at(uint32_t session)
{
	unsigned int at = 0;

	while (at < darr_len(evpn_df_waiting) && evpn_df_waiting[at].session != session)
		at++;
	return at;
}

static void evpn_df_waits(uint32_t session)
{
	const unsigned int at = evpn_df_waiting_at(session);

	if (at == darr_len(evpn_df_waiting))
		darr_push(evpn_df_waiting, ((struct evpn_df_waiting){ .session = session }));
	evpn_df_waiting[at].count++;
}

bool rib_evpn_df_words_wait(uint32_t session)
{
	/* a session without a word has no row */
	return darr_len(evpn_df_waiting) >
	       (evpn_df_waiting_at(session) < darr_len(evpn_df_waiting));
}

static struct event *t_evpn_df_words_over;

/* The replays that wait for the words of an earlier session (zebra_evpn_df_words_ahead()) */
static void evpn_df_words_over(struct event *event)
{
	zebra_vxlan_evpn_replay_sync_flush();
}

/*
 * The one end of an entry: it was applied, its session or its VRF went. With the last
 * word of a session the replays are looked at again, from the event loop: who takes
 * the entries out may be in the middle of the queue, or of the session's close.
 */
static void wq_evpn_free(struct wq_evpn_wrapper *w)
{
	unsigned int at;

	if (w->type == WQ_EVPN_WRAPPER_TYPE_ES_ROLE || w->type == WQ_EVPN_WRAPPER_TYPE_ES_PORT) {
		at = evpn_df_waiting_at(w->session);
		if (!--evpn_df_waiting[at].count) {
			darr_remove(evpn_df_waiting, at);
			event_add_event(zrouter.master, evpn_df_words_over, NULL, 0,
					&t_evpn_df_words_over);
		}
		if (!darr_len(evpn_df_waiting))
			darr_free(evpn_df_waiting);
	}
	evpn_es_word_clear(&w->word);
	XFREE(MTYPE_WQ_WRAPPER, w);
}

enum wq_label_types {
	WQ_LABEL_FTN_UNINSTALL,
	WQ_LABEL_LABELS_PROCESS,
};

struct wq_label_wrapper {
	enum wq_label_types type;
	vrf_id_t vrf_id;
	/* the session that said it */
	struct zebra_sayer by;

	struct prefix p;
	enum lsp_types_t ltype;
	uint8_t route_type;
	uint16_t route_instance;

	bool add_p;
	bool replace_p;
	struct zapi_labels zl;

	int afi;
};

static void rib_addnode(struct route_node *rn, struct route_entry *re);

/* %pRN is already a printer for route_nodes that just prints the prefix */
#ifdef _FRR_ATTRIBUTE_PRINTFRR
#pragma FRR printfrr_ext "%pZN" (struct route_node *)
#endif

static const char *subqueue2str(enum meta_queue_indexes index)
{
	switch (index) {
	case META_QUEUE_NHG:
		return "NHG Objects";
	case META_QUEUE_EVPN:
		return "EVPN/VxLan Objects";
	case META_QUEUE_EARLY_ROUTE:
		return "Early Route Processing";
	case META_QUEUE_EARLY_LABEL:
		return "Early Label Handling";
	case META_QUEUE_CONNECTED:
		return "Connected Routes";
	case META_QUEUE_KERNEL:
		return "Kernel Routes";
	case META_QUEUE_STATIC:
		return "Static Routes";
	case META_QUEUE_NOTBGP:
		return "OSPF/ISIS Routes";
	case META_QUEUE_BGP:
		return "BGP Routes";
	case META_QUEUE_OTHER:
		return "Other Routes";
	case META_QUEUE_GR_RUN:
		return "Graceful Restart";
	case META_QUEUE_FINISHED_STARTUP:
		return "Finished Startup";
	}

	return "Unknown";
}

/* Handler for 'show zebra metaq' */
int zebra_show_metaq_counter(struct vty *vty, bool uj)
{
	struct meta_queue *mq = zrouter.mq;
	struct ttable *tt = NULL;
	char *table = NULL;
	json_object *json = NULL;
	json_object *json_table = NULL;

	if (!mq)
		return CMD_WARNING;

	/* Create a table for subqueue details */
	tt = ttable_new(&ttable_styles[TTSTYLE_ASCII]);
	ttable_add_row(tt, "SubQ|Current|Max Size|Total");

	/* Add rows for each subqueue */
	for (uint8_t i = 0; i < MQ_SIZE; i++) {
		ttable_add_row(tt, "%s|%u|%u|%u", subqueue2str(i), mq->subq[i]->count,
			       mq->max_subq[i], mq->total_subq[i]);
	}

	/* For a better formatting between the content and separator */
	tt->style.cell.rpad = 2;
	tt->style.cell.lpad = 1;
	ttable_restyle(tt);

	if (uj) {
		json = json_object_new_object();
		/* Add MetaQ summary to the JSON object */
		json_object_int_add(json, "currentSize", mq->size);
		json_object_int_add(json, "maxSize", mq->max_metaq);
		json_object_int_add(json, "total", mq->total_metaq);

		/* Convert the table to JSON and add it to the main JSON object */
		/* n = name/string, u = unsigned int */
		json_table = ttable_json(tt, "sddd");
		json_object_object_add(json, "subqueues", json_table);
		vty_json(vty, json);
	} else {
		vty_out(vty, "MetaQ Summary\n");
		vty_out(vty, "Current Size\t: %u\n", mq->size);
		vty_out(vty, "Max Size\t: %u\n", mq->max_metaq);
		vty_out(vty, "Total\t\t: %u\n", mq->total_metaq);

		/* Dump the table */
		table = ttable_dump(tt, "\n");
		vty_out(vty, "%s\n", table);
		XFREE(MTYPE_TMP_TTABLE, table);
	}

	/* Clean up the table */
	ttable_del(tt);

	return CMD_SUCCESS;
}

printfrr_ext_autoreg_p("ZN", printfrr_zebra_node);
static ssize_t printfrr_zebra_node(struct fbuf *buf, struct printfrr_eargs *ea,
				   const void *ptr)
{
	struct route_node *rn = (struct route_node *)ptr;
	ssize_t rv = 0;

	/* just the table number? */
	if (ea->fmt[0] == 't') {
		rib_dest_t *dest;
		struct route_entry *re = NULL;

		ea->fmt++;

		if (!rn)
			return bputch(buf, '!');

		dest = rib_dest_from_rnode(rn);
		if (dest)
			re = re_list_first(&dest->routes);
		if (re)
			rv += bprintfrr(buf, "%u", re->table);
		else
			rv += bputch(buf, '?');

	} else {
		char cbuf[PREFIX_STRLEN * 2 + 6];
		struct rib_table_info *info;

		if (!rn)
			return bputs(buf, "{(route_node *) NULL}");

		srcdest_rnode2str(rn, cbuf, sizeof(cbuf));
		rv += bputs(buf, cbuf);

		info = srcdest_rnode_table_info(rn);
		if (info->safi == SAFI_MULTICAST)
			rv += bputs(buf, " (MRIB)");
	}
	return rv;
}

#define rnode_debug(node, vrf_id, msg, ...)                                    \
	do {                                                                   \
		struct vrf *_vrf = vrf_lookup_by_id(vrf_id);                    \
		zlog_debug("%s: (%s:%pZNt):%pZN: " msg, __func__,              \
			   VRF_LOGNAME(_vrf), node, node, ##__VA_ARGS__);       \
	} while (0)

#define rnode_info(node, vrf_id, msg, ...)                                     \
	do {                                                                   \
		struct vrf *vrf = vrf_lookup_by_id(vrf_id);                    \
		zlog_info("%s: (%s:%pZNt):%pZN: " msg, __func__,               \
			  VRF_LOGNAME(vrf), node, node, ##__VA_ARGS__);        \
	} while (0)

char *zebra_rib_dump_re_status(const struct route_entry *re, char *buf, size_t len)
{
	if (re->status == 0) {
		snprintfrr(buf, len, "None ");
		return buf;
	}

	snprintfrr(buf, len, "%s%s%s%s%s%s%s%s%s",
		   CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED) ? "Removed " : "",
		   CHECK_FLAG(re->status, ROUTE_ENTRY_CHANGED) ? "Changed " : "",
		   CHECK_FLAG(re->status, ROUTE_ENTRY_LABELS_CHANGED) ? "Label Changed " : "",
		   CHECK_FLAG(re->status, ROUTE_ENTRY_QUEUED) ? "Queued " : "",
		   CHECK_FLAG(re->status, ROUTE_ENTRY_ROUTE_REPLACING) ? "Replacing " : "",
		   CHECK_FLAG(re->status, ROUTE_ENTRY_INSTALLED) ? "Installed " : "",
		   CHECK_FLAG(re->status, ROUTE_ENTRY_FAILED) ? "Failed " : "",
		   CHECK_FLAG(re->status, ROUTE_ENTRY_KERNEL_CONNECTED) ? "Kernel's " : "",
		   CHECK_FLAG(re->status, ROUTE_ENTRY_NO_WAY) ? "No way " : "");
	return buf;
}

uint8_t route_distance(int type)
{
	uint8_t distance;

	if ((unsigned)type >= array_size(route_info))
		distance = 150;
	else
		distance = route_info[type].distance;

	return distance;
}

int is_zebra_valid_kernel_table(uint32_t table_id)
{
	if ((table_id == RT_TABLE_UNSPEC) || (table_id == RT_TABLE_LOCAL)
	    || (table_id == RT_TABLE_COMPAT))
		return 0;

	return 1;
}

int is_zebra_main_routing_table(uint32_t table_id)
{
	if (table_id == rt_table_main_id)
		return 1;
	return 0;
}

int zebra_check_addr(const struct prefix *p)
{
	if (p->family == AF_INET) {
		uint32_t addr;

		addr = ntohl(p->u.prefix4.s_addr);

		if ((IPV4_NET127(addr) || IN_CLASSD(addr)) && !cmd_allow_reserved_ranges_get())
			return 0;

		if (IPV4_LINKLOCAL(addr) && !IPV4_CLASS_E(addr))
			return 0;
	}
	if (p->family == AF_INET6) {
		if (IN6_IS_ADDR_LOOPBACK(&p->u.prefix6))
			return 0;
		if (IN6_IS_ADDR_LINKLOCAL(&p->u.prefix6))
			return 0;
	}
	return 1;
}

/*
 * The one place that says which entry a route entry goes by. One that is in a table
 * is on the list of that, so that whoever knows what is lost finds it.
 */
static void route_entry_goes_by(struct route_entry *re, struct nhg_hash_entry *nhe)
{
	if (re->rn && re->nhe)
		nhg_entries_del(&re->nhe->entries, re);
	re->nhe = nhe;
	if (re->rn && nhe)
		nhg_entries_add_tail(&nhe->entries, re);
}

/* The entry gets into the list of a node, or NULL: out of it */
static void route_entry_is_in(struct route_entry *re, struct route_node *rn)
{
	struct nhg_hash_entry *nhe = re->nhe;

	route_entry_goes_by(re, NULL);
	re->rn = rn;
	route_entry_goes_by(re, nhe);
}

static void route_entry_attach_ref(struct route_entry *re,
				   struct nhg_hash_entry *new)
{
	route_entry_goes_by(re, new);
	re->nhe_id = new->id;
	re->nhe_installed_id = 0;

	zebra_nhg_increment_ref(new);
}

static void route_entry_update_original_nhe(struct route_entry *re, struct nhg_hash_entry *nhe)
{
	re->nhe_received = nhe;
	zebra_nhg_increment_ref(nhe);
}

/* Replace (if 'new_nhghe') or clear (if that's NULL) an re's nhe. */
int route_entry_update_nhe(struct route_entry *re,
			   struct nhg_hash_entry *new_nhghe)
{
	int ret = 0;
	struct nhg_hash_entry *old_nhg = NULL;

	if (new_nhghe == NULL) {
		old_nhg = re->nhe;

		/*
		 * If nhe_received points to the same NHG being deleted,
		 * decrement its refcount and clear it. This handles the case
		 * where re->nhe and re->nhe_received point to the same NHG
		 * (e.g., when route was initially added with the same NHG).
		 */
		if (re->nhe_received && re->nhe_received == re->nhe) {
			zebra_nhg_decrement_ref(re->nhe_received);
			re->nhe_received = NULL;
		}

		re->nhe_id = 0;
		re->nhe_installed_id = 0;
		route_entry_goes_by(re, NULL);
		goto done;
	}

	if ((re->nhe_id != 0) && re->nhe && (re->nhe != new_nhghe)) {
		/* Capture previous nhg, if any */
		old_nhg = re->nhe;

		route_entry_attach_ref(re, new_nhghe);
	} else if (!re->nhe)
		/* This is the first time it's being attached */
		route_entry_attach_ref(re, new_nhghe);

done:
	/* Detach / deref previous nhg */

	if (old_nhg) {
		/*
		 * If nhe_received points to the old NHG, update it to
		 * the new one. This handles the case where nhe_received
		 * and nhe are the same (e.g., RMAC routes or routes
		 * before resolution).
		 *
		 * Note: If nhe_received points to a different NHG
		 * (the true original received NHG), it is left untouched.
		 */
		if (re->nhe_received == old_nhg) {
			zebra_nhg_decrement_ref(old_nhg);
			if (new_nhghe)
				zebra_nhg_increment_ref(new_nhghe);
			re->nhe_received = new_nhghe;
		}

		/* Return true if we are deleting the previous NHE */
		if (old_nhg->refcnt == 1)
			ret = 1;

		zebra_nhg_decrement_ref(old_nhg);
	}

	return ret;
}

struct route_entry *rib_match(afi_t afi, safi_t safi, vrf_id_t vrf_id,
			      const union g_addr *addr,
			      struct route_node **rn_out)
{
	struct prefix p;
	struct route_table *table;
	struct route_node *rn;
	struct route_entry *match = NULL;

	/* Lookup table.  */
	table = zebra_vrf_table(afi, safi, vrf_id);
	if (!table)
		return NULL;

	memset(&p, 0, sizeof(p));
	p.family = afi;
	if (afi == AFI_IP) {
		p.u.prefix4 = addr->ipv4;
		p.prefixlen = IPV4_MAX_BITLEN;
	} else {
		p.u.prefix6 = addr->ipv6;
		p.prefixlen = IPV6_MAX_BITLEN;
	}

	rn = route_node_match(table, &p);

	while (rn) {
		rib_dest_t *dest;

		route_unlock_node(rn);

		dest = rib_dest_from_rnode(rn);
		if (dest && dest->selected_fib
		    && !CHECK_FLAG(dest->selected_fib->status,
				   ROUTE_ENTRY_REMOVED))
			match = dest->selected_fib;

		/* If there is no selected route or matched route is EGP, go up
		   tree. */
		if (!match) {
			do {
				rn = rn->parent;
			} while (rn && rn->info == NULL);
			if (rn)
				route_lock_node(rn);
		} else {
			if (match->type != ZEBRA_ROUTE_CONNECT &&
			    match->type != ZEBRA_ROUTE_LOCAL) {
				if (!CHECK_FLAG(match->status,
						ROUTE_ENTRY_INSTALLED))
					return NULL;
			}

			if (rn_out)
				*rn_out = rn;
			return match;
		}
	}
	return NULL;
}

/*
 * Is this RIB labeled-unicast? It must be of type BGP and all paths
 * (nexthops) must have a label.
 */
int zebra_rib_labeled_unicast(struct route_entry *re)
{
	struct nexthop *nexthop = NULL;
	struct zebra_vrf *zvrf = vrf_info_lookup(re->vrf_id);

	if ((re->type != ZEBRA_ROUTE_BGP) &&
	    !zvrf->zebra_mpls_fec_nexthop_resolution)
		return 0;

	for (ALL_NEXTHOPS(re->nhe->nhg, nexthop))
		if (!nexthop->nh_label || !nexthop->nh_label->num_labels)
			return 0;

	return 1;
}

/*
 * What the clients that redistribute have of rn is decided, unless the prefix is
 * looked at again: it is decided then.
 */
static void rib_redist_decide(const struct route_node *rn)
{
	const rib_dest_t *dest = rib_dest_from_rnode(rn);

	if (dest && !CHECK_FLAG(dest->flags, MQ_BIT_MASK))
		zebra_redistribute_route(rn, ZEBRA_REDIST_DECIDED, dest->selected_fib);
}

/* Update flag indicates whether this is a "replace" or not. Currently, this
 * is only used for IPv4.
 */
void rib_install_kernel(struct route_node *rn, struct route_entry *re,
			struct route_entry *old)
{
	struct rib_table_info *info = srcdest_rnode_table_info(rn);
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(re->vrf_id);
	enum zebra_dplane_result ret;

	rib_dest_t *dest = rib_dest_from_rnode(rn);

	/*
	 * Install the resolved nexthop object first.
	 */
	zebra_nhg_install_kernel(re->nhe, re->type);

	/*
	 * If this is a replace to a new RE let the originator of the RE
	 * know that they've lost
	 */
	if (old && (old != re) && (old->type != re->type))
		zsend_route_notify_owner(rn, old, ZAPI_ROUTE_BETTER_ADMIN_WON,
					 info->afi, info->safi);

	/* Update fib selection */
	dest->selected_fib = re;

	/* Send add or update */
	if (old)
		ret = dplane_route_update(rn, re, old);
	else
		ret = dplane_route_add(rn, re);

	switch (ret) {
	case ZEBRA_DPLANE_REQUEST_QUEUED:
		SET_FLAG(re->status, ROUTE_ENTRY_QUEUED);

		if (old) {
			SET_FLAG(old->status, ROUTE_ENTRY_QUEUED);
			SET_FLAG(re->status, ROUTE_ENTRY_ROUTE_REPLACING);
		}

		if (zvrf)
			zvrf->installs_queued++;
		break;
	case ZEBRA_DPLANE_REQUEST_FAILURE:
	{
		flog_err(EC_ZEBRA_DP_INSTALL_FAIL,
			 "(%s:%u:%u)%pRN: Failed to enqueue dataplane install",
			 zvrf_name(zvrf), re->vrf_id, re->table, rn);
		/* no answer is to come */
		rib_redist_decide(rn);
		break;
	}
	case ZEBRA_DPLANE_REQUEST_SUCCESS:
		if (zvrf)
			zvrf->installs++;
		break;
	}

	return;
}

/* re is the entry that the kernel took last, NULL: it has none that is known */
static void rib_kernel_last(struct route_node *rn, const struct route_entry *re)
{
	struct route_entry *each;

	RNODE_FOREACH_RE (rn, each)
		each->kernel_last = each == re;
}

/* Whether zebra has the entry from the kernel alone: no client sent it to this zebra */
static bool rib_is_restored(const struct route_entry *re)
{
	return CHECK_FLAG(re->flags, ZEBRA_FLAG_SELFROUTE) && re->session == RIB_SESSION_KERNEL;
}

/*
 * The kernel took the route that ctx asked for. That of the earlier zebra is
 * replaced by it, if it is not the same entry's: a later request can have given
 * the entry another number, so ctx says what it was for. The kernel has a route
 * of the system already, zebra asks for the end of the one before it alone.
 */
static void rib_left_answered(struct route_node *rn, const struct zebra_dplane_ctx *ctx)
{
	int type = dplane_ctx_get_type(ctx);
	struct route_entry *re;

	RNODE_FOREACH_RE (rn, re) {
		if (RSYSTEM_ROUTE(type))
			re->left = re->left && re->type != dplane_ctx_get_old_type(ctx);
		else
			re->left = rib_is_restored(re) && re->type == type &&
				   re->instance == dplane_ctx_get_instance(ctx) &&
				   CHECK_FLAG(dplane_ctx_get_flags(ctx), ZEBRA_FLAG_SELFROUTE);
	}
}

/* The kernel is asked for the end of its route of the type, whatever entry it is of */
static void rib_left_ends(struct route_node *rn, int type)
{
	struct route_entry *re;

	RNODE_FOREACH_RE (rn, re)
		re->left = re->left && re->type != type;
}

/*
 * The kernel refused the route that ctx asked for, and has the one before it
 * still. But without nexthop objects zebra asks for the place of an IPv6 route by
 * a delete and an add, see netlink_put_route_update_msg(): that one is gone.
 */
static void rib_left_refused(struct route_node *rn, const struct zebra_dplane_ctx *ctx)
{
	bool objects = zrouter.zav.supports_nhgs && zebra_nhg_kernel_nexthops_enabled();
	int old_type = dplane_ctx_get_old_type(ctx);

	if (dplane_ctx_is_update(ctx) && rn->p.family == AF_INET6 && !objects &&
	    !zrouter.zav.v6_rr_semantics && !RSYSTEM_ROUTE(old_type))
		rib_left_ends(rn, old_type);
}

static enum rib_unclaimed_does rib_left_does(const struct route_node *rn,
					     const struct route_entry *re)
{
	const struct route_entry *other;
	bool others = false;

	RNODE_FOREACH_RE (rn, other)
		others = others || (other != re && CHECK_FLAG(other->status, ROUTE_ENTRY_QUEUED));
	return rib_unclaimed_does(re->left || CHECK_FLAG(re->status, ROUTE_ENTRY_QUEUED), others);
}

/* Uninstall the route from kernel. */
void rib_uninstall_kernel(struct route_node *rn, struct route_entry *re)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(re->vrf_id);

	__attribute__((unused)) char buf[PREFIX2STR_BUFFER] = { 0 };

	enum zebra_dplane_result result = dplane_route_delete(rn, re);

	/* zebra let go of it */
	rib_kernel_last(rn, NULL);
	rib_dest_from_rnode(rn)->kernel_as_told = false;
	rib_left_ends(rn, re->type);
	re->unclaimed = false;

	frrtrace(3, frr_zebra, rib_uninstall_kernel_route, srcdest_rnode2str(rn, buf, sizeof(buf)),
		 re->nhe, result);

	switch (result) {
	case ZEBRA_DPLANE_REQUEST_QUEUED:
		if (zvrf)
			zvrf->removals_queued++;
		break;
	case ZEBRA_DPLANE_REQUEST_FAILURE:
		flog_err(EC_ZEBRA_DP_INSTALL_FAIL,
			 "(%s:%u:%u)%pRN: Failed to enqueue dataplane uninstall",
			 zvrf_name(zvrf), re->vrf_id, re->table, rn);
		break;
	case ZEBRA_DPLANE_REQUEST_SUCCESS:
		if (zvrf)
			zvrf->removals++;
		break;
	}

	return;
}

/*
 * Whether re, which is marked removed, can be unlinked. One that a sweep took
 * may have to wait for an answer, see rib_unclaimed_answered().
 */
static bool rib_unclaimed_settled(struct route_node *rn, struct route_entry *re)
{
	if (!re->unclaimed)
		return true;

	switch (rib_left_does(rn, re)) {
	case RIB_UNCLAIMED_WAITS:
		return false;
	case RIB_UNCLAIMED_ENDS:
		rib_uninstall_kernel(rn, re);
		break;
	case RIB_UNCLAIMED_GOES:
		break;
	}
	return true;
}

/*
 * rib_can_delete_dest
 *
 * Returns true if the given dest can be deleted from the table.
 */
static int rib_can_delete_dest(rib_dest_t *dest)
{
	if (re_list_first(&dest->routes)) {
		return 0;
	}

	/* The work queue has the node and comes to the dest. */
	if (CHECK_FLAG(dest->flags, MQ_BIT_MASK))
		return 0;

	/*
	 * Unresolved rnh's are stored on the default route's list
	 *
	 * dest->rnode can also be the source prefix node in an
	 * ipv6 sourcedest table.  Fortunately the prefix of a
	 * source prefix node can never be the default prefix.
	 */
	if (is_default_prefix(&dest->rnode->p))
		return 0;

	/*
	 * Don't delete the dest if we have to update the FPM about this
	 * prefix.
	 */
	if (CHECK_FLAG(dest->flags, RIB_DEST_UPDATE_FPM))
		return 0;

	return 1;
}

void zebra_rib_evaluate_rn_nexthops(struct route_node *rn, uint64_t seq, bool rt_delete)
{
	rib_dest_t *dest = rib_dest_from_rnode(rn);
	struct rib_table_info *info = srcdest_rnode_table_info(rn);
	struct rnh *rnh, *next;

	/*
	 * We are storing the rnh's associated with
	 * the tracked nexthop as a list of the rnh's
	 * on the rn that we have matched to.  As an
	 * example if you have these rnh's:
	 * rnh 1.1.1.1
	 * rnh 1.1.1.2
	 * rnh 1.1.3.4
	 * rnh 4.5.6.7
	 * Now imagine that you have in the tree these
	 * prefix's:
	 * 1.1.1.1/32
	 * 1.1.1.0/24
	 * 1.1.0.0/16
	 * 0.0.0.0/0
	 *
	 * The 1.1.1.1 rnh would be stored on 1.1.1.1/32
	 * The 1.1.1.2 rnh would be stored on 1.1.1.0/24
	 * The 1.1.3.4 rnh would be stored on the 1.1.0.0/16
	 * and finally the 4.5.6.7 would be stored on the 0.0.0.0/0
	 * prefix.
	 *
	 * Unresolved rnh's are placed at the top
	 * of the tree list.( 0.0.0.0/0 for v4 and 0::0/0 for v6 )
	 * As such for each rn we need to walk up the tree
	 * and see if any rnh's need to see if they
	 * would match a more specific route
	 *
	 * Now if a 1.1.1.2/32 prefix was added to the tree
	 * this function would start at this new node and
	 * see that the 1.1.1.2/32 node has no rnh's and
	 * there is nothing to do on this node currently,
	 * so the function would walk the parent pointers, until the
	 * 1.1.1.0/24 node is hit with the 1.1.1.2 rnh.  This function
	 * would then call zebra_evaluate_rnh() which would then
	 * do a LPM and match on the 1.1.1.2/32 node.  This function
	 * would then pull the 1.1.1.2 rnh off the 1.1.1.0/24 node
	 * and place it on the 1.1.1.1/32 node and notify the upper
	 * level protocols interested about the change( as necessary ).
	 * At this point in time a sequence number is added to note
	 * that the rnh has been moved.
	 * The function would also continue to walk up the tree
	 * looking at the list of rnh's and moving them around
	 * as necessary.  Since in this example nothing else
	 * would change no further actions are made.
	 *
	 * Another case to consider is a node being deleted
	 * suppose the 1.1.1.2/32 route is being deleted.
	 * This function would start at the 1.1.1.1/32 node,
	 * perform a LPM and settle on the 1.1.1.0/24 node
	 * as where it belongs.  The code would update appropriate
	 * interested parties and additionally also mark the sequence
	 * number and walk up the tree.  Eventually it would get to
	 * the 1.1.1.0/24 node and since the seqno matches we would
	 * know that it is not necessary to reconsider this node
	 * as it was already moved to this spot.
	 *
	 * This all works because each node's parent pointer points
	 * to a node that has a prefix that contains this node.  Eventually
	 * the parent traversal will hit the 0.0.0.0/0 node and we know
	 * we are done.  We know this is pretty efficient because when
	 * a more specific is added as we walk the tree we can
	 * find the rnh's that matched to a less specific very easily
	 * and move them to a more specific node.  Also vice-versa as a
	 * more specific node is removed.
	 *
	 * Long term the rnh code might be improved some as the rnh's
	 * are stored as a list.  This might be transformed to a better
	 * data structure.  This has not proven to be necessary yet as
	 * that we have not seen any particular case where a rn is
	 * storing more than a couple rnh's.  If we find a case
	 * where this matters something might need to be done.
	 */
	while (rn) {
		if (IS_ZEBRA_DEBUG_NHT_DETAILED)
			zlog_debug(
				"%s: (%s:%u:%u)%pRN Being examined for Nexthop Tracking Count: %zd",
				__func__, zvrf_name(info->zvrf), zvrf_id(info->zvrf),
				info->table_id, rn,
				dest ? rnh_list_count(&dest->nht) : 0);

		if (rt_delete && (!dest || !rnh_list_count(&dest->nht))) {
			if (IS_ZEBRA_DEBUG_NHT_DETAILED)
				zlog_debug("(%s:%u:%u)%pRN has no tracking NHTs. Bailing",
					   zvrf_name(info->zvrf), zvrf_id(info->zvrf),
					   info->table_id, rn);
			break;
		}
		if (!dest) {
			rn = rn->parent;
			if (rn)
				dest = rib_dest_from_rnode(rn);
			continue;
		}
		/*
		 * If we have any rnh's stored in the nht list
		 * then we know that this route node was used for
		 * nht resolution and as such we need to call the
		 * nexthop tracking evaluation code
		 */
		for (rnh = rnh_list_first(&dest->nht); rnh; rnh = next) {
			struct zebra_vrf *zvrf =
				zebra_vrf_lookup_by_id(rnh->vrf_id);
			struct prefix *p = &rnh->node->p;

			next = rnh_list_next(&dest->nht, rnh);

			if (IS_ZEBRA_DEBUG_NHT_DETAILED)
				zlog_debug("(%s:%u:%u)%pRN has Nexthop (%s:%u:%u)%pRN depending on it, evaluating %" PRIu64
					   ":%" PRIu64,
					   zvrf_name(info->zvrf), zvrf_id(info->zvrf),
					   info->table_id, rn, zvrf_name(zvrf), zvrf_id(zvrf),
					   zvrf->table_id, rnh->node, seq, rnh->seqno);

			/*
			 * If we have evaluated this node on this pass
			 * already, due to following the tree up
			 * then we know that we can move onto the next
			 * rnh to process.
			 *
			 * Additionally we call zebra_evaluate_rnh
			 * when we gc the dest.  In this case we know
			 * that there must be no other re's where
			 * we were originally as such we know that
			 * that sequence number is ok to respect.
			 */
			if (rnh->seqno == seq) {
				if (IS_ZEBRA_DEBUG_NHT_DETAILED)
					zlog_debug(
						"    Node processed and moved already");
				continue;
			}

			/*
			 * zebra_evaluate_rnh() re-resolves every rnh tracking
			 * this prefix (one per client), and each one that
			 * resolves elsewhere is moved off this list.  Only the
			 * saved next has to stay on it, so step past the ones
			 * queued right behind us; they are handled by this call.
			 */
			while (next && next->node == rnh->node)
				next = rnh_list_next(&dest->nht, next);

			rnh->seqno = seq;
			zebra_evaluate_rnh(zvrf, family2afi(p->family), 0, p,
					   rnh->safi);
		}

		rn = rn->parent;
		if (rn)
			dest = rib_dest_from_rnode(rn);
	}
}

/* The one place that frees a dest: nobody finds it any more, by its node or by a group. */
static void rib_dest_free(struct route_node *rn)
{
	rib_dest_t *dest = rn->info;

	zebra_nhg_prefix_goes_by(dest, 0, 0);
	assert(!nhg_prefixes_anywhere(dest));
	rnh_list_fini(&dest->nht);
	rn->info = NULL;
	XFREE(MTYPE_RIB_DEST, dest);
}

/*
 * rib_gc_dest
 *
 * Garbage collect the rib dest corresponding to the given route node
 * if appropriate.
 *
 * Returns true if the dest was deleted, false otherwise.
 */
int rib_gc_dest(struct route_node *rn)
{
	rib_dest_t *dest;

	dest = rib_dest_from_rnode(rn);
	if (!dest)
		return 0;

	if (!rib_can_delete_dest(dest))
		return 0;

	if (IS_ZEBRA_DEBUG_RIB) {
		struct zebra_vrf *zvrf;

		zvrf = rib_dest_vrf(dest);
		rnode_debug(rn, zvrf_id(zvrf), "removing dest from table");
	}

	zebra_rib_evaluate_rn_nexthops(rn, zebra_router_get_next_sequence(),
				       true);
	zebra_redistribute_route(rn, ZEBRA_REDIST_DECIDED, NULL);

	rib_dest_free(rn);

	/*
	 * Release the one reference that we keep on the route node.
	 */
	route_unlock_node(rn);
	return 1;
}

void zebra_rtable_node_cleanup(struct route_table *table,
			       struct route_node *node)
{
	struct route_entry *re, *next;

	RNODE_FOREACH_RE_SAFE (node, re, next) {
		rib_unlink(node, re);
	}

	zebra_node_info_cleanup(node);
}

void zebra_node_info_cleanup(struct route_node *node)
{
	if (node->info)
		rib_dest_free(node);
}

static void rib_process_add_fib(struct zebra_vrf *zvrf, struct route_node *rn,
				struct route_entry *new)
{
	/* Update real nexthop. This may actually determine if nexthop is active
	 * or not. */
	if (!nexthop_group_active_nexthop_num(&(new->nhe->nhg))) {
		UNSET_FLAG(new->status, ROUTE_ENTRY_CHANGED);
		return;
	}

	if (IS_ZEBRA_DEBUG_RIB)
		zlog_debug("(%s:%u:%u)%pRN: Adding route rn %p, re %p (%s)",
			   zvrf_name(zvrf), zvrf_id(zvrf), new->table, rn, rn,
			   new, zebra_route_string(new->type));

	/* If labeled-unicast route, install transit LSP. */
	if (zebra_rib_labeled_unicast(new))
		zebra_mpls_lsp_install(zvrf, rn, new);

	rib_install_kernel(rn, new, NULL);

	UNSET_FLAG(new->status, ROUTE_ENTRY_CHANGED);
}

static void rib_process_del_fib(struct zebra_vrf *zvrf, struct route_node *rn,
				struct route_entry *old)
{
	/* Uninstall from kernel. */
	if (IS_ZEBRA_DEBUG_RIB)
		zlog_debug("(%s:%u:%u)%pRN: Deleting route rn %p, re %p (%s)",
			   zvrf_name(zvrf), zvrf_id(zvrf), old->table, rn, rn,
			   old, zebra_route_string(old->type));

	/* If labeled-unicast route, uninstall transit LSP. */
	if (zebra_rib_labeled_unicast(old))
		zebra_mpls_lsp_uninstall(zvrf, rn, old);

	rib_uninstall_kernel(rn, old);

	/* Update nexthop for route, reset changed flag. */
	/* Note: this code also handles the Linux case when an interface goes
	 * down, causing the kernel to delete routes without sending DELROUTE
	 * notifications
	 */
	if (RIB_KERNEL_ROUTE(old))
		SET_FLAG(old->status, ROUTE_ENTRY_REMOVED);
	else
		UNSET_FLAG(old->status, ROUTE_ENTRY_CHANGED);
}

static void rib_process_update_fib(struct zebra_vrf *zvrf,
				   struct route_node *rn,
				   struct route_entry *old,
				   struct route_entry *new)
{
	int nh_active = 0;

	/*
	 * We have to install or update if a new route has been selected or
	 * something has changed.
	 */
	if (new != old || CHECK_FLAG(new->status, ROUTE_ENTRY_CHANGED)) {
		/* Update the nexthop; we could determine here that nexthop is
		 * inactive. */
		if (nexthop_group_active_nexthop_num(&(new->nhe->nhg)))
			nh_active = 1;

		/* If nexthop is active, install the selected route, if
		 * appropriate. If
		 * the install succeeds, cleanup flags for prior route, if
		 * different from
		 * newly selected.
		 */
		if (nh_active) {
			if (IS_ZEBRA_DEBUG_RIB) {
				if (new != old)
					zlog_debug(
						"(%s:%u:%u)%pRN: Updating route rn %p, re %p (%s) old %p (%s)",
						zvrf_name(zvrf), zvrf_id(zvrf),
						new->table, rn, rn, new,
						zebra_route_string(new->type),
						old,
						zebra_route_string(old->type));
				else
					zlog_debug(
						"(%s:%u:%u)%pRN: Updating route rn %p, re %p (%s)",
						zvrf_name(zvrf), zvrf_id(zvrf),
						new->table, rn, rn, new,
						zebra_route_string(new->type));
			}

			/* If labeled-unicast route, uninstall transit LSP. */
			if (zebra_rib_labeled_unicast(old))
				zebra_mpls_lsp_uninstall(zvrf, rn, old);

			/*
			 * Non-system route should be installed.
			 * If labeled-unicast route, install transit
			 * LSP.
			 */
			if (zebra_rib_labeled_unicast(new))
				zebra_mpls_lsp_install(zvrf, rn, new);

			rib_install_kernel(rn, new, old);
		}

		/*
		 * If nexthop for selected route is not active or install
		 * failed, we
		 * may need to uninstall and delete for redistribution.
		 */
		if (!nh_active) {
			if (IS_ZEBRA_DEBUG_RIB) {
				if (new != old)
					zlog_debug(
						"(%s:%u:%u)%pRN: Deleting route rn %p, re %p (%s) old %p (%s) - nexthop inactive",
						zvrf_name(zvrf), zvrf_id(zvrf),
						new->table, rn, rn, new,
						zebra_route_string(new->type),
						old,
						zebra_route_string(old->type));
				else
					zlog_debug(
						"(%s:%u:%u)%pRN: Deleting route rn %p, re %p (%s) - nexthop inactive",
						zvrf_name(zvrf), zvrf_id(zvrf),
						new->table, rn, rn, new,
						zebra_route_string(new->type));
			}

			/*
			 * When we have gotten to this point
			 * the new route entry has no nexthops
			 * that are usable and as such we need
			 * to remove the old route, but only
			 * if we were the one who installed
			 * the old route
			 */
			if (!RIB_SYSTEM_ROUTE(old)) {
				/* If labeled-unicast route, uninstall transit
				 * LSP. */
				if (zebra_rib_labeled_unicast(old))
					zebra_mpls_lsp_uninstall(zvrf, rn, old);

				rib_uninstall_kernel(rn, old);
			}
		}
	} else {
		/*
		 * Same route selected; check if in the FIB and if not,
		 * re-install. This is housekeeping code to deal with
		 * race conditions in kernel with linux netlink reporting
		 * interface up before IPv4 or IPv6 protocol is ready
		 * to add routes.
		 */
		if (!CHECK_FLAG(new->status, ROUTE_ENTRY_INSTALLED) ||
		    RIB_SYSTEM_ROUTE(new))
			rib_install_kernel(rn, new, NULL);
	}

	/* Update prior route. */
	if (new != old)
		UNSET_FLAG(old->status, ROUTE_ENTRY_CHANGED);

	/* Clear changed flag. */
	UNSET_FLAG(new->status, ROUTE_ENTRY_CHANGED);
}

static struct route_entry *rib_choose_best_type(uint8_t route_type,
						struct route_entry *current,
						struct route_entry *alternate)
{
	/*
	 * We know that alternate and current are now non-NULL
	 */
	if (alternate->type == route_type) {
		if (current->type != route_type)
			return alternate;

		/* both are connected.  are either loop or vrf? */
		struct nexthop *nexthop = NULL;

		for (ALL_NEXTHOPS(alternate->nhe->nhg, nexthop)) {
			struct interface *ifp = if_lookup_by_index(
				nexthop->ifindex, alternate->vrf_id);

			if (ifp && if_is_loopback(ifp))
				return alternate;
		}

		for (ALL_NEXTHOPS(current->nhe->nhg, nexthop)) {
			struct interface *ifp = if_lookup_by_index(
				nexthop->ifindex, current->vrf_id);

			if (ifp && if_is_loopback(ifp))
				return current;
		}

		/* Neither are loop or vrf so pick best metric  */
		if (alternate->metric < current->metric)
			return alternate;

		return current;
	}

	return NULL;
}

/* Check if 'alternate' RIB entry is better than 'current'. */
static struct route_entry *rib_choose_best(struct route_entry *current,
					   struct route_entry *alternate)
{
	struct route_entry *possible;

	if (current == NULL)
		return alternate;

	/* filter route selection in following order:
	 * - Local beats Connected
	 * - connected beats other types
	 * - if both connected, loopback or vrf wins
	 * - lower distance beats higher
	 * - lower metric beats higher for equal distance
	 * - last, hence oldest, route wins tie break.
	 */

	/* Connected or Local routes. Check to see if either are a vrf
	 * or loopback interface.  If not, pick the last connected
	 * route of the set of lowest metric connected routes.
	 */
	possible = rib_choose_best_type(ZEBRA_ROUTE_LOCAL, current, alternate);
	if (possible)
		return possible;

	possible = rib_choose_best_type(ZEBRA_ROUTE_CONNECT, current, alternate);
	if (possible)
		return possible;

	if (current->type == ZEBRA_ROUTE_CONNECT ||
	    current->type == ZEBRA_ROUTE_LOCAL)
		return current;

	/* higher distance loses */
	if (alternate->distance < current->distance)
		return alternate;
	if (current->distance < alternate->distance)
		return current;

	/* metric tie-breaks equal distance */
	if (alternate->metric < current->metric)
		return alternate;

	return current;
}

/* The entries the kernel is to get one of, as far as they were gone through. */
struct rib_choice {
	/* the best of all others, that is the one zebra selects */
	struct route_entry *selected;
	/* the best of those that go to the FIB whatever is selected */
	struct route_entry *override;
};

/* Whether the entry can be chosen, its nexthops being what was decided last. */
static bool rib_entry_can_win(const struct route_entry *re)
{
	return !CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED) &&
	       (re->distance != DISTANCE_INFINITY || re->type == ZEBRA_ROUTE_KERNEL) &&
	       nexthop_group_active_nexthop_num(&re->nhe->nhg);
}

/* Take one more entry into the choice, returns the one that loses by it (NULL: none). */
static struct route_entry *rib_choice_add(struct rib_choice *choice, struct route_entry *re)
{
	struct route_entry **best = CHECK_FLAG(re->flags, ZEBRA_FLAG_FIB_OVERRIDE)
					    ? &choice->override
					    : &choice->selected;
	struct route_entry *before = *best;

	*best = rib_choose_best(before, re);
	return *best == re ? before : re;
}

static struct route_entry *rib_choice_fib(const struct rib_choice *choice)
{
	return choice->override ? choice->override : choice->selected;
}

/* The entry rib_process() takes for the FIB when no nexthop is to be decided again. */
static struct route_entry *rib_chosen(const struct route_node *rn)
{
	struct rib_choice choice = {};
	struct route_entry *re;

	RNODE_FOREACH_RE (rn, re)
		if (rib_entry_can_win(re))
			rib_choice_add(&choice, re);
	return rib_choice_fib(&choice);
}

/*
 * Withdraw the main-table copy that a kernel table import made of a kernel
 * route that the kernel has removed.  Other routes are withdrawn once the
 * dataplane delete completes (rib_process_result_import_table_del()), but
 * zebra sends no delete for a kernel route.
 */
static void rib_process_import_table_del_kernel(struct route_node *rn, struct route_entry *re)
{
	struct zebra_vrf *zvrf;
	afi_t afi;
	safi_t safi;

	zvrf = zebra_vrf_lookup_by_id(re->vrf_id);
	if (!zvrf)
		return;

	afi = family2afi(rn->p.family);
	for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++) {
		if (!zebra_vrf_imports_table(zvrf, afi, safi, re->table))
			continue;

		zebra_del_import_table_entry(zvrf, safi, rn, re);
	}
}

/*
 * The kernel lost an entry, and no answer has told of it yet: that is for the
 * answer about the entry that has its place in the FIB now.
 */
static void rib_pass_on_loss(struct route_entry *from, struct route_entry *to)
{
	if (!from || from == to || !CHECK_FLAG(from->status, ROUTE_ENTRY_SEND_NHT_REMOVAL))
		return;
	UNSET_FLAG(from->status, ROUTE_ENTRY_SEND_NHT_REMOVAL);
	SET_FLAG(to->status, ROUTE_ENTRY_SEND_NHT_REMOVAL);
}

/* Core function for processing routing information base. */
static void rib_process(struct route_node *rn)
{
	struct route_entry *re;
	struct route_entry *next;
	struct route_entry *old_selected = NULL;
	struct route_entry *new_selected = NULL;
	struct route_entry *old_fib = NULL;
	struct route_entry *new_fib = NULL;
	struct route_entry *loser;
	struct rib_choice choice = {};
	rib_dest_t *dest;
	struct zebra_vrf *zvrf = NULL;
	struct vrf *vrf;
	struct route_entry *proto_re_changed = NULL;
	vrf_id_t vrf_id = VRF_UNKNOWN;
	safi_t safi = SAFI_UNICAST;
	bool unanswered;

	if (IS_ZEBRA_DEBUG_RIB || IS_ZEBRA_DEBUG_RIB_DETAILED) {
		struct rib_table_info *info = srcdest_rnode_table_info(rn);

		assert(info);
		safi = info->safi;
	}

	assert(rn);

	dest = rib_dest_from_rnode(rn);
	/*
	 * We have an enqueued node with nothing to process here
	 * let's just finish up and return;
	 */
	if (!dest)
		return;

	zvrf = rib_dest_vrf(dest);
	vrf_id = zvrf_id(zvrf);

	vrf = vrf_lookup_by_id(vrf_id);

	/*
	 * we can have rn's that have a NULL info pointer
	 * (dest).  As such let's not let the deref happen
	 * additionally we know RNODE_FOREACH_RE_SAFE
	 * will not iterate so we are ok.
	 */
	if (IS_ZEBRA_DEBUG_RIB_DETAILED) {
		struct route_entry *rent = re_list_first(&dest->routes);

		zlog_debug("(%s:%u:%u)%pRN safi %u: Processing rn %p", VRF_LOGNAME(vrf), vrf_id,
			   rent ? rent->table : 0, rn, safi, rn);
	}

	old_fib = dest->selected_fib;

	RNODE_FOREACH_RE_SAFE (rn, re, next) {
		if (IS_ZEBRA_DEBUG_RIB_DETAILED) {
			char flags_buf[128];
			char status_buf[128];

			zlog_debug("(%s:%u:%u)%pRN safi %u: Examine re %p (%s) status: %sflags: %sdist %d metric %d",
				   VRF_LOGNAME(vrf), vrf_id, re->table, rn, safi, re,
				   zebra_route_string(re->type),
				   zebra_rib_dump_re_status(re, status_buf, sizeof(status_buf)),
				   zclient_dump_route_flags(re->flags, flags_buf,
							    sizeof(flags_buf)),
				   re->distance, re->metric);
		}

		/* Currently selected re. */
		if (CHECK_FLAG(re->flags, ZEBRA_FLAG_SELECTED)) {
			assert(old_selected == NULL);
			old_selected = re;
		}

		/* Skip deleted entries from selection */
		if (CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
			continue;

		/*
		 * If the route entry has changed, verify/resolve
		 * the nexthops associated with the entry.
		 *
		 * In any event if we have nexthops that are not active
		 * then we cannot use this particular route entry so
		 * skip it.
		 */
		if (CHECK_FLAG(re->status, ROUTE_ENTRY_CHANGED)) {
			proto_re_changed = re;
			if (!nexthop_active_update(rn, re, old_fib)) {
				struct rib_table_info *info;

				if (re->type == ZEBRA_ROUTE_TABLE) {
					/* XXX: HERE BE DRAGONS!!!!!
					 * In all honesty, I have not yet
					 * figured out what this part does or
					 * why the ROUTE_ENTRY_CHANGED test
					 * above is correct or why we need to
					 * delete a route here, and also not
					 * whether this concerns both selected
					 * and fib route, or only selected
					 * or only fib
					 *
					 * This entry was rejected by the install
					 * filter of the protocol table, we need to
					 * delete it */
					if (re != old_selected) {
						if (IS_ZEBRA_DEBUG_RIB)
							zlog_debug("%s: (%s:%u:%u)%pRN: imported via import-table but rejected by the install filter of the protocol table",
								   __func__, VRF_LOGNAME(vrf),
								   vrf_id, re->table, rn);
						rib_unlink(rn, re);
						continue;
					} else
						SET_FLAG(re->status,
							 ROUTE_ENTRY_REMOVED);
				}

				info = srcdest_rnode_table_info(rn);
				zsend_route_notify_owner(
					rn, re, ZAPI_ROUTE_FAIL_INSTALL,
					info->afi, info->safi);
				continue;
			}
		}

		loser = rib_entry_can_win(re) ? rib_choice_add(&choice, re) : re;
		if (loser)
			UNSET_FLAG(loser->status, ROUTE_ENTRY_CHANGED);
	} /* RNODE_FOREACH_RE */

	new_selected = choice.selected;
	new_fib = rib_choice_fib(&choice);

	/* After the cycle is finished, the following pointers will be set:
	 * old_selected --- RE entry currently having SELECTED
	 * new_selected --- RE entry that is newly SELECTED
	 * old_fib      --- RE entry currently in kernel FIB
	 * new_fib      --- RE entry that is newly to be in kernel FIB
	 * proto_re_changed -- RE that is the last changed entry in the
	 *                     list of RE's.
	 *
	 * new_selected will get SELECTED flag, and is going to be redistributed
	 * the zclients. new_fib (which can be new_selected) will be installed
	 * in kernel.
	 */

	if (IS_ZEBRA_DEBUG_RIB_DETAILED) {
		struct route_entry *entry;

		entry = old_selected
				? old_selected
				: new_selected
					  ? new_selected
					  : old_fib ? old_fib
						    : new_fib ? new_fib : NULL;

		zlog_debug("(%s:%u:%u)%pRN safi %u: After processing: old_selected %p new_selected %p old_fib %p new_fib %p",
			   VRF_LOGNAME(vrf), vrf_id, entry ? entry->table : 0, rn, safi,
			   (void *)old_selected, (void *)new_selected, (void *)old_fib,
			   (void *)new_fib);
	}

	/* Buffer ROUTE_ENTRY_CHANGED here, because it will get cleared if
	 * fib == selected */
	bool selected_changed = new_selected && CHECK_FLAG(new_selected->status,
							   ROUTE_ENTRY_CHANGED);

	/* Update SELECTED entry */
	if (old_selected != new_selected || selected_changed) {

		if (new_selected && new_selected != new_fib)
			UNSET_FLAG(new_selected->status, ROUTE_ENTRY_CHANGED);

		if (new_selected)
			SET_FLAG(new_selected->flags, ZEBRA_FLAG_SELECTED);

		if (old_selected) {
			/*
			 * We need to check to see if the old_selected was
			 * something that was removed from the kernel.  At
			 * this point in time we do not have any code that
			 * let's us track nhgs to re's so when we have an
			 * interface down event, we cannot just mark the
			 * route entries as no longer installed.  We can
			 * make do for the moment with Kernel/Connected/Local
			 * routes because we know if we have a removal/addition
			 * of one of those route types, we had a very very
			 * quick interface flap and zebra was unable to
			 * finish up processing the down event before
			 * new up events have come in.
			 */
			if (new_selected && CHECK_FLAG(old_selected->status, ROUTE_ENTRY_REMOVED) &&
			    RSYSTEM_ROUTE(old_selected->type))
				SET_FLAG(old_selected->status, ROUTE_ENTRY_SEND_NHT_REMOVAL);

			if (old_selected != new_selected)
				UNSET_FLAG(old_selected->flags,
					   ZEBRA_FLAG_SELECTED);
		}
	}

	/*
	 * If zebra has a new_selected and a proto_re_changed
	 * entry that was not the old selected and the protocol
	 * is different, zebra should notify the upper level
	 * protocol that the sent down entry was not selected
	 */
	if (new_selected && proto_re_changed &&
	    proto_re_changed != old_selected &&
	    new_selected->type != proto_re_changed->type) {
		struct rib_table_info *info = srcdest_rnode_table_info(rn);

		zsend_route_notify_owner(rn, proto_re_changed,
					 ZAPI_ROUTE_BETTER_ADMIN_WON, info->afi,
					 info->safi);
	}

	/* an entry that stays in the FIB has lost nothing with the selected one */
	if (new_fib && new_fib != old_fib) {
		rib_pass_on_loss(old_selected, new_fib);
		rib_pass_on_loss(old_fib, new_fib);
	}

	/* Update fib according to selection results */
	if (new_fib && old_fib)
		rib_process_update_fib(zvrf, rn, old_fib, new_fib);
	else if (new_fib)
		rib_process_add_fib(zvrf, rn, new_fib);
	else if (old_fib && !RIB_KERNEL_ROUTE(old_fib))
		rib_process_del_fib(zvrf, rn, old_fib);
	else if (old_fib && CHECK_FLAG(old_fib->status, ROUTE_ENTRY_REMOVED))
		rib_process_import_table_del_kernel(rn, old_fib);

	/*
	 * A route of the kernel's own ends with the word of the kernel, and nothing is
	 * asked of the dataplane for it. Nor is there an answer to come when the request
	 * for the next route could not be made, or for a route that went already.
	 */
	if (new_fib)
		unanswered = old_fib && old_fib != new_fib && RIB_KERNEL_ROUTE(old_fib) &&
			     !CHECK_FLAG(new_fib->status, ROUTE_ENTRY_QUEUED);
	else
		unanswered = !old_fib || RIB_KERNEL_ROUTE(old_fib);

	zebra_redistribute_route(rn, ZEBRA_REDIST_DECIDED, new_fib);

	/* Remove all RE entries queued for removal */
	RNODE_FOREACH_RE_SAFE (rn, re, next) {
		if (CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED)) {
			if (!rib_unclaimed_settled(rn, re))
				continue;
			if (IS_ZEBRA_DEBUG_RIB) {
				rnode_debug(rn, vrf_id, "rn %p, removing re %p",
					    (void *)rn, (void *)re);
			}
			rib_unlink(rn, re);
		}
	}

	/*
	 * Check if the dest can be deleted now. The node was in one sub-queue,
	 * and is out of it. It stays for the default prefix, for an entry that is not in
	 * use and for the FPM: who tracks a next hop here hears of the end all the same.
	 */
	UNSET_FLAG(dest->flags, MQ_BIT_MASK);
	if (!rib_gc_dest(rn) && unanswered)
		zebra_rib_evaluate_rn_nexthops(rn, zebra_router_get_next_sequence(), true);
}

static void zebra_rib_evaluate_mpls(struct route_node *rn)
{
	rib_dest_t *dest = rib_dest_from_rnode(rn);
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);

	if (!dest)
		return;

	if (CHECK_FLAG(dest->flags, RIB_DEST_UPDATE_LSPS)) {
		if (IS_ZEBRA_DEBUG_MPLS)
			zlog_debug(
				"%s(%u): Scheduling all LSPs upon RIB completion",
				zvrf_name(zvrf), zvrf_id(zvrf));
		zebra_mpls_lsp_schedule(zvrf);
		mpls_unmark_lsps_for_processing(rn);
	}
}

/*
 * Utility to match route with dplane context data
 */
static bool rib_route_match_ctx(const struct route_entry *re,
				const struct zebra_dplane_ctx *ctx,
				bool is_update, bool async)
{
	bool result = false;

	if (is_update) {
		/*
		 * In 'update' case, we test info about the 'previous' or
		 * 'old' route
		 */
		if ((re->type == dplane_ctx_get_old_type(ctx)) &&
		    (re->instance == dplane_ctx_get_old_instance(ctx))) {
			result = true;

			/* We use an extra test for statics, and another for
			 * kernel routes.
			 */
			if (re->type == ZEBRA_ROUTE_STATIC && !async &&
			    (re->distance != dplane_ctx_get_old_distance(ctx) ||
			     re->metric != dplane_ctx_get_old_metric(ctx))) {
				result = false;
			} else if (re->type == ZEBRA_ROUTE_KERNEL &&
				   re->metric != dplane_ctx_get_old_metric(ctx)) {
				result = false;
			}
		}

	} else {
		/*
		 * Ordinary, single-route case using primary context info
		 */
		if ((dplane_ctx_get_op(ctx) != DPLANE_OP_ROUTE_DELETE) &&
		    CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED)) {
			/* Skip route that's been deleted */
			goto done;
		}

		if ((re->type == dplane_ctx_get_type(ctx)) &&
		    (re->instance == dplane_ctx_get_instance(ctx))) {
			result = true;

			/* We use an extra test for statics, and another for
			 * kernel routes.
			 */
			if (re->type == ZEBRA_ROUTE_STATIC && !async &&
			    (re->distance != dplane_ctx_get_distance(ctx) ||
			     re->metric != dplane_ctx_get_metric(ctx))) {
				result = false;
			} else if (re->type == ZEBRA_ROUTE_KERNEL &&
				   re->metric != dplane_ctx_get_metric(ctx)) {
				result = false;
			} else if (re->type == ZEBRA_ROUTE_CONNECT ||
				   re->type == ZEBRA_ROUTE_LOCAL) {
				result = nexthop_group_equal_no_recurse(
					&re->nhe->nhg, dplane_ctx_get_ng(ctx));
			}
		}
	}

done:
	return result;
}

static void zebra_rib_fixup_system(struct route_node *rn)
{
	struct route_entry *re;

	RNODE_FOREACH_RE(rn, re) {
		struct nexthop *nhop;

		if (!RIB_SYSTEM_ROUTE(re))
			continue;

		if (CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
			continue;

		SET_FLAG(re->status, ROUTE_ENTRY_INSTALLED);
		UNSET_FLAG(re->status, ROUTE_ENTRY_QUEUED);
		UNSET_FLAG(re->status, ROUTE_ENTRY_ROUTE_REPLACING);

		for (ALL_NEXTHOPS(re->nhe->nhg, nhop)) {
			if (CHECK_FLAG(nhop->flags, NEXTHOP_FLAG_RECURSIVE))
				continue;

			SET_FLAG(nhop->flags, NEXTHOP_FLAG_FIB);
		}
	}
}

static bool rib_route_is_kernels(const struct route_entry *re);
static void rib_answer_done(struct route_node *rn, const struct route_entry *dropped);

/* Route comparison logic, with various special cases. */
static bool rib_compare_routes(const struct route_entry *re1, const struct route_entry *re2,
			       bool replace)
{
	bool kernels = rib_route_is_kernels(re1) && rib_route_is_kernels(re2);

	/* the kernel replaces its own route also where zebra takes one for a connected one */
	if (re1->type != re2->type && !(kernels && replace))
		return false;

	if (re1->instance != re2->instance)
		return false;

	/* The kernel has a route of its own for each metric. */
	if ((kernels || re1->type == ZEBRA_ROUTE_STATIC) && re1->metric != re2->metric)
		return false;

	if (re1->type == ZEBRA_ROUTE_KERNEL && !replace)
		return false;

	if (CHECK_FLAG(re1->flags, ZEBRA_FLAG_RR_USE_DISTANCE) &&
	    re1->distance != re2->distance)
		return false;

	if (kernels && replace)
		return true;

	/* We support multiple connected routes: this supports multiple
	 * v6 link-locals, and we also support multiple addresses in the same
	 * subnet on a single interface.
	 */
	if ((re1->type == ZEBRA_ROUTE_CONNECT || re1->type == ZEBRA_ROUTE_LOCAL) &&
	    (re1->nhe->nhg.nexthop->ifindex == re2->nhe->nhg.nexthop->ifindex))
		return true;

	if (re1->type != ZEBRA_ROUTE_CONNECT && re1->type != ZEBRA_ROUTE_LOCAL)
		return true;

	return false;
}

/*
 * Compare nexthop lists from a route and a dplane context; test whether
 * the list installed in the FIB matches the route's list.
 * Set 'changed_p' to 'true' if there were changes to the route's
 * installed nexthops.
 *
 * Return 'false' if any ACTIVE route nexthops are not mentioned in the FIB
 * list.
 */
static bool rib_update_nhg_from_ctx(struct nexthop_group *re_nhg,
				    const struct nexthop_group *ctx_nhg,
				    bool *changed_p)
{
	bool matched_p = true;
	struct nexthop *nexthop, *ctx_nexthop;

	/* First ctx nh must match the RIB walk: active, non-recursive,
	 * non-duplicate (nexthop_next_active_resolved skips duplicate nh).
	 */
	ctx_nexthop = ctx_nhg->nexthop;
	if (ctx_nexthop && (CHECK_FLAG(ctx_nexthop->flags, NEXTHOP_FLAG_RECURSIVE) ||
			    !CHECK_FLAG(ctx_nexthop->flags, NEXTHOP_FLAG_ACTIVE) ||
			    CHECK_FLAG(ctx_nexthop->flags, NEXTHOP_FLAG_DUPLICATE)))
		ctx_nexthop = nexthop_next_active_resolved(ctx_nexthop);

	for (ALL_NEXTHOPS_PTR(re_nhg, nexthop)) {

		if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_RECURSIVE))
			continue;

		if (!CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_ACTIVE))
			continue;

		if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_DUPLICATE))
			continue;

		/* Check for a FIB nexthop corresponding to the RIB nexthop */
		if (!nexthop_same(ctx_nexthop, nexthop)) {
			/* If the FIB doesn't know about the nexthop,
			 * it's not installed
			 */
			if (IS_ZEBRA_DEBUG_RIB_DETAILED ||
			    IS_ZEBRA_DEBUG_NHG_DETAIL) {
				zlog_debug("%s: no ctx match for rib nh %pNHv %s",
					   __func__, nexthop,
					   (CHECK_FLAG(nexthop->flags,
						       NEXTHOP_FLAG_FIB) ?
					    "(FIB)":""));
			}
			matched_p = false;

			if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_FIB))
				*changed_p = true;

			UNSET_FLAG(nexthop->flags, NEXTHOP_FLAG_FIB);

			/* Keep checking nexthops */
			continue;
		}

		if (CHECK_FLAG(ctx_nexthop->flags, NEXTHOP_FLAG_FIB)) {
			if (!CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_FIB)) {
				if (IS_ZEBRA_DEBUG_NHG_DETAIL)
					zlog_debug("%s: rib nh %pNHv -> installed",
						   __func__, nexthop);

				*changed_p = true;
			}

			SET_FLAG(nexthop->flags, NEXTHOP_FLAG_FIB);
		} else {
			if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_FIB)) {
				if (IS_ZEBRA_DEBUG_NHG_DETAIL)
					zlog_debug("%s: rib nh %pNHv -> uninstalled",
						   __func__, nexthop);

				*changed_p = true;
			}

			UNSET_FLAG(nexthop->flags, NEXTHOP_FLAG_FIB);
		}

		ctx_nexthop = nexthop_next_active_resolved(ctx_nexthop);
	}

	return matched_p;
}

/*
 * Update a route from a dplane context. This consolidates common code
 * that can be used in processing of results from FIB updates, and in
 * async notification processing.
 * The return is 'true' if the installed nexthops changed; 'false' otherwise.
 */
static bool rib_update_re_from_ctx(struct route_entry *re,
				   struct route_node *rn,
				   struct zebra_dplane_ctx *ctx)
{
	bool matched;
	const struct nexthop_group *ctxnhg;
	bool is_selected = false; /* Is 're' currently the selected re? */
	bool changed_p = false; /* Change to nexthops? */
	rib_dest_t *dest;
	struct vrf *vrf;

	vrf = vrf_lookup_by_id(re->vrf_id);

	dest = rib_dest_from_rnode(rn);
	if (dest)
		is_selected = (re == dest->selected_fib);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("update_from_ctx: (%s:%u:%u)%pRN: %sSELECTED, re %p",
			   VRF_LOGNAME(vrf), re->vrf_id, re->table, rn,
			   (is_selected ? "" : "NOT "), re);

	/* Update zebra's nexthop FIB flag for each nexthop that was installed.
	 * If the installed set differs from the set requested by the rib/owner,
	 * we use the fib-specific nexthop-group to record the actual FIB
	 * status.
	 */
	ctxnhg = dplane_ctx_get_ng(ctx);

	if (IS_ZEBRA_DEBUG_RIB)
		zlog_debug("(%s:%u:%u)%pRN update_from_ctx()", VRF_LOGNAME(vrf), re->vrf_id,
			   re->table, rn);

	if (ctxnhg->nexthop == NULL)
		return true;

	matched = rib_update_nhg_from_ctx(&(re->nhe->nhg), ctxnhg, &changed_p);

	if (matched) {
		if (IS_ZEBRA_DEBUG_RIB)
			zlog_debug(
				"(%s:%u:%u)%pRN update_from_ctx(): rib nhg matched, changed '%s'",
				VRF_LOGNAME(vrf), re->vrf_id, re->table, rn,
				(changed_p ? "true" : "false"));
	}

	return changed_p;
}

/*
 * Helper to locate a zebra route-node from a dplane context. This is used
 * when processing dplane results, e.g. Note well: the route-node is returned
 * with a ref held - route_unlock_node() must be called eventually.
 */
struct route_node *rib_find_rn_from_ctx(const struct zebra_dplane_ctx *ctx)
{
	struct route_table *table = NULL;
	struct route_node *rn = NULL;
	const struct prefix *dest_pfx, *src_pfx;
	uint32_t tableid = dplane_ctx_get_table(ctx);
	vrf_id_t vrf_id = dplane_ctx_get_vrf(ctx);

	/* Locate rn and re(s) from ctx */
	table = zebra_vrf_lookup_table_with_table_id(dplane_ctx_get_afi(ctx),
						     dplane_ctx_get_safi(ctx), vrf_id, tableid);

	if (table == NULL) {
		if (IS_ZEBRA_DEBUG_DPLANE) {
			zlog_debug("Failed to find route for ctx: no table for afi %d, safi %d, (%s:%u:%u)%pFX",
				   dplane_ctx_get_afi(ctx), dplane_ctx_get_safi(ctx),
				   vrf_id_to_name(vrf_id), vrf_id, tableid,
				   dplane_ctx_get_dest(ctx));
		}
		goto done;
	}

	dest_pfx = dplane_ctx_get_dest(ctx);
	src_pfx = dplane_ctx_get_src(ctx);

	rn = srcdest_rnode_get(table, dest_pfx,
			       src_pfx ? (struct prefix_ipv6 *)src_pfx : NULL);

done:
	return rn;
}

static void rib_process_result_import_table_add(struct route_node *rn, struct route_entry *re)
{
	struct zebra_vrf *zvrf;
	rib_dest_t *dest;
	afi_t afi;
	safi_t safi;

	if (!rn || !re)
		return;

	dest = rib_dest_from_rnode(rn);
	if (!dest || re != dest->selected_fib)
		return;

	if (CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED) ||
	    !CHECK_FLAG(re->status, ROUTE_ENTRY_INSTALLED))
		return;

	afi = family2afi(rn->p.family);
	zvrf = zebra_vrf_lookup_by_id(re->vrf_id);
	if (!zvrf)
		return;

	for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++) {
		if (!zebra_vrf_imports_table(zvrf, afi, safi, re->table))
			continue;

		zebra_add_import_table_entry(zvrf, safi, rn, re);
	}
}

static void rib_process_result_import_table_del(const struct zebra_dplane_ctx *ctx)
{
	const struct nexthop_group *nhg;
	const struct prefix *p;
	struct zebra_vrf *zvrf;
	afi_t afi;
	safi_t safi;
	uint32_t table_id;
	uint32_t metric;
	uint32_t nhe_id;
	uint32_t flags;
	uint8_t distance;

	if (!ctx)
		return;

	afi = dplane_ctx_get_afi(ctx);
	table_id = dplane_ctx_get_table(ctx);
	p = dplane_ctx_get_dest(ctx);
	zvrf = zebra_vrf_lookup_by_id(dplane_ctx_get_vrf(ctx));
	if (!p || !zvrf || afi == AFI_MAX)
		return;

	nhg = dplane_ctx_get_ng(ctx);
	metric = dplane_ctx_get_metric(ctx);
	distance = dplane_ctx_get_distance(ctx);
	nhe_id = dplane_ctx_get_nhe_id(ctx);
	flags = dplane_ctx_get_flags(ctx);

	for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++) {
		if (!zebra_vrf_imports_table(zvrf, afi, safi, table_id))
			continue;

		rib_delete(afi, safi, zvrf->vrf->vrf_id, ZEBRA_ROUTE_TABLE, table_id, flags, p,
			   NULL, nhg ? nhg->nexthop : NULL, nhe_id, zvrf->table_id, metric,
			   distance, false);
	}
}

/* The kernel has no route of zebra for the prefix */
static void rib_node_lost(struct route_node *rn)
{
	rib_dest_t *dest = rib_dest_from_rnode(rn);

	if (dest) {
		dest->kernel = (struct zebra_rnh_node){ .lost = true };
		zebra_nhg_prefix_goes_by(dest, 0, 0);
		dest->kernel_source = false;
		dest->kernel_as_told = false;
		rib_kernel_last(rn, NULL);
	}
}

/* The kernel dropped its route of the prefix, whatever entry it was of */
static void rib_node_dropped(struct route_node *rn)
{
	struct route_entry *re;

	rib_node_lost(rn);
	RNODE_FOREACH_RE (rn, re)
		re->left = false;
}

/*
 * The kernel took or refused the route that ctx asked for, with re the entry
 * that asked. An IPv6 route takes the place of another one by a delete and an
 * add, unless zebra runs with --v6-rr-semantics: refused, there is none.
 */
static void rib_node_result(struct route_node *rn, const struct route_entry *re,
			    const struct zebra_dplane_ctx *ctx, bool taken)
{
	rib_dest_t *dest = rib_dest_from_rnode(rn);

	if (!dest)
		return;
	if (!taken && rn->p.family == AF_INET6 && !zrouter.zav.v6_rr_semantics) {
		rib_node_lost(rn);
		return;
	}
	zebra_rnh_node_result(&dest->kernel, re && re == dest->selected_fib, taken);
	if (taken) {
		zebra_nhg_prefix_goes_by(dest, dplane_ctx_get_nhe_id(ctx), dplane_ctx_get_seq(ctx));
		dest->kernel_source = CHECK_FLAG(dplane_ctx_get_flags(ctx),
						 ZEBRA_FLAG_GATEWAY_SOURCE);
		/*
		 * Without an entry it is not known which one the kernel has: that has
		 * gone, or a later request has given it another number.
		 */
		rib_kernel_last(rn, re);
		dest->kernel_as_told = zebra_redistribute_is_as_told(rn, dplane_ctx_get_type(ctx),
								     dplane_ctx_get_instance(ctx),
								     dplane_ctx_get_vrf(ctx));
	} else if (dest->kernel.refused)
		zebra_nhg_route_kept(dest->kernel_nhe_id);
}

/*
 * An entry that waited for the answer goes now. Not by rib_process(): that would
 * ask again for a route which the kernel refused, and wait for the next answer.
 * The entry in the FIB is left to it: the sweep queued the node.
 */
static void rib_unclaimed_answered(struct route_node *rn)
{
	const rib_dest_t *dest = rib_dest_from_rnode(rn);
	struct route_entry *re, *next;
	bool gone = false;

	RNODE_FOREACH_RE_SAFE (rn, re, next) {
		if (!re->unclaimed || re == dest->selected_fib || !rib_unclaimed_settled(rn, re))
			continue;
		rib_unlink(rn, re);
		gone = true;
	}
	if (gone)
		rib_gc_dest(rn);
}

/*
 * Route-update results processing after async dataplane update.
 */
static void rib_process_result(struct zebra_dplane_ctx *ctx)
{
	struct zebra_vrf *zvrf = NULL;
	struct vrf *vrf;
	struct route_node *rn = NULL;
	struct route_entry *re = NULL, *old_re = NULL, *rib;
	bool is_update = false;
	enum dplane_op_e op;
	enum zebra_dplane_result status;
	uint64_t seq, old_seq;
	rib_dest_t *dest;
	bool fib_changed = false;
	struct rib_table_info *info;
	bool rt_delete = false;

	zvrf = zebra_vrf_lookup_by_id(dplane_ctx_get_vrf(ctx));
	vrf = vrf_lookup_by_id(dplane_ctx_get_vrf(ctx));

	/* Locate rn and re(s) from ctx */
	rn = rib_find_rn_from_ctx(ctx);
	if (rn == NULL) {
		if (IS_ZEBRA_DEBUG_DPLANE) {
			zlog_debug("Failed to process dplane results: no route for (%s:%u:%u)%pRN (%s:%u:%u)%pFX",
				   VRF_LOGNAME(vrf), dplane_ctx_get_vrf(ctx),
				   dplane_ctx_get_table(ctx), rn, VRF_LOGNAME(vrf),
				   dplane_ctx_get_vrf(ctx), dplane_ctx_get_table(ctx),
				   dplane_ctx_get_dest(ctx));
		}
		goto done;
	}

	dest = rib_dest_from_rnode(rn);
	info = srcdest_rnode_table_info(rn);

	op = dplane_ctx_get_op(ctx);
	status = dplane_ctx_get_status(ctx);

	if (IS_ZEBRA_DEBUG_DPLANE_DETAIL)
		zlog_debug(
			"(%s:%u:%u)%pRN Processing dplane result ctx %p, op %s result %s",
			VRF_LOGNAME(vrf), dplane_ctx_get_vrf(ctx),
			dplane_ctx_get_table(ctx), rn, ctx, dplane_op2str(op),
			dplane_res2str(status));

	/*
	 * Update is a bit of a special case, where we may have both old and new
	 * routes to post-process.
	 */
	is_update = dplane_ctx_is_update(ctx);

	seq = dplane_ctx_get_seq(ctx);
	old_seq = dplane_ctx_get_old_seq(ctx);

	/*
	 * Resolve the result back to the entry the operation was issues for.
	 * dplane_ctx_route_init() stamps re->dplane_sequence and
	 * ctx->zd_seq unconditionally, so for anything zebra originated the
	 * sequence is an exact identity: it names one entry, and it cannot
	 * collapse both roles onto the same one.
	 *
	 * REMOVED entries are deliberately eligible here. An entry can be
	 * replaced or deleted while its own result is still in flight, and it
	 * is still the owner of that result - rib_delnode() only sets the flag
	 * and leaves the entry linked until rib_process() is called.
	 *
	 * A zero old_seq means the update was issued with old_re == re, i.e.
	 * zebra re-pushed one entry in place, so there is no distinct old side
	 * to look for and old_re is left NULL.
	 */
	RNODE_FOREACH_RE (rn, rib) {
		if (re == NULL && rib->dplane_sequence == seq)
			re = rib;

		if (is_update && old_re == NULL && old_seq != 0 && rib->dplane_sequence == old_seq)
			old_re = rib;

		/* Have we found the routes we need to work on? */
		if (re && (!is_update || old_re || old_seq == 0))
			break;
	}

	if (re) {
		/*
		 * Currently FRR expects a second async dplane ctx for the asic_offloaded
		 * case, where FRR gets the result of the offload success failure
		 * But if we are asic_offloaded and the first response fails we
		 * know that the dplane provider has not successfully sent the route
		 * operation at all to the dplane and as such we will never get
		 * a second async response to the request.  In this case we know
		 * that we should just mark it as no longer queued at all.
		 */
		if (zrouter.zav.asic_offloaded && status == ZEBRA_DPLANE_REQUEST_FAILURE)
			UNSET_FLAG(re->status, ROUTE_ENTRY_QUEUED);

		if (!zrouter.zav.asic_offloaded ||
		    (CHECK_FLAG(re->flags, ZEBRA_FLAG_OFFLOADED) ||
		     CHECK_FLAG(re->flags, ZEBRA_FLAG_OFFLOAD_FAILED))) {
			UNSET_FLAG(re->status, ROUTE_ENTRY_ROUTE_REPLACING);
			UNSET_FLAG(re->status, ROUTE_ENTRY_QUEUED);
		}
	} else {
		if (IS_ZEBRA_DEBUG_DPLANE_DETAIL)
			zlog_debug("(%s:%u:%u):%pRN No entry owns dplane result, op %s result %s seq %" PRIu64
				   " old_seq %" PRIu64 ": superseded or unlinked",
				   VRF_LOGNAME(vrf), dplane_ctx_get_vrf(ctx),
				   dplane_ctx_get_table(ctx), rn, dplane_op2str(op),
				   dplane_res2str(status), seq, old_seq);
	}

	if (old_re) {
		UNSET_FLAG(old_re->status, ROUTE_ENTRY_QUEUED);
	} else {
		/*
		 * Only worth reporting when the ctx returned a distinct old side:
		 * for an install old_re is legitimately NULL.
		 */
		if (is_update && old_seq != 0 && IS_ZEBRA_DEBUG_DPLANE_DETAIL)
			zlog_debug("(%s:%u:%u):%pRN No entry owns the old side of dplane result, op %s old_seq %" PRIu64
				   ": unlinked while in flight",
				   VRF_LOGNAME(vrf), dplane_ctx_get_vrf(ctx),
				   dplane_ctx_get_table(ctx), rn, dplane_op2str(op), old_seq);
	}

	if (op == DPLANE_OP_ROUTE_INSTALL || op == DPLANE_OP_ROUTE_UPDATE) {
		/* it was taken, and dropped since with its nexthops */
		bool dropped = re && status == ZEBRA_DPLANE_REQUEST_SUCCESS &&
			       zebra_nhg_lost_since(re->nhe, seq);

		if (status == ZEBRA_DPLANE_REQUEST_SUCCESS)
			rib_left_answered(rn, ctx);
		else
			rib_left_refused(rn, ctx);
		if (dropped)
			rib_node_dropped(rn);
		else
			rib_node_result(rn, re, ctx, status == ZEBRA_DPLANE_REQUEST_SUCCESS);

		if (dropped) {
			UNSET_FLAG(re->status, ROUTE_ENTRY_INSTALLED | ROUTE_ENTRY_FAILED);
			if (old_re)
				UNSET_FLAG(old_re->status,
					   ROUTE_ENTRY_INSTALLED | ROUTE_ENTRY_FAILED);
		} else if (status == ZEBRA_DPLANE_REQUEST_SUCCESS) {
			if (re) {
				UNSET_FLAG(re->status, ROUTE_ENTRY_FAILED);
				SET_FLAG(re->status, ROUTE_ENTRY_INSTALLED);
				/*
				 * It took the place of any other of zebra's,
				 * also of one that a refused request left.
				 */
				RNODE_FOREACH_RE (rn, rib)
					if (rib != re && !RIB_SYSTEM_ROUTE(rib))
						UNSET_FLAG(rib->status, ROUTE_ENTRY_INSTALLED);
			}
			/*
			 * On an update operation from the same route type
			 * context retrieval currently has no way to know
			 * which was the old and which was the new.
			 * So don't unset our flags that we just set.
			 */
			if (old_re && old_re != re) {
				UNSET_FLAG(old_re->status, ROUTE_ENTRY_FAILED);
				UNSET_FLAG(old_re->status,
					   ROUTE_ENTRY_INSTALLED);
			}

			/* Update zebra route based on the results in
			 * the context struct.
			 */
			if (re) {
				fib_changed =
					rib_update_re_from_ctx(re, rn, ctx);

				if (!fib_changed) {
					if (IS_ZEBRA_DEBUG_DPLANE_DETAIL)
						zlog_debug(
							"(%s:%u:%u)%pRN no fib change for re",
							VRF_LOGNAME(vrf),
							dplane_ctx_get_vrf(ctx),
							dplane_ctx_get_table(
								ctx),
							rn);
				}

				/*
				 * The nhe_installed_id stores the actually installed
				 * nhg id.  This can be different than the nhe_id in
				 * that if you have a recursive singleton through another
				 * singleton it can show this.  See the
				 * zebra_recursive_nhg_installed topotest for examples
				 * of how we got here
				 */
				re->nhe_installed_id = dplane_ctx_get_nhe_id(ctx);

				rib_process_result_import_table_add(rn, re);
			}

			/*
			 * System routes are weird in that they
			 * allow multiple to be installed that match
			 * to the same prefix, so after we get the
			 * result we need to clean them up so that
			 * we can actually use them.
			 */
			if ((re && RIB_SYSTEM_ROUTE(re)) ||
			    (old_re && RIB_SYSTEM_ROUTE(old_re)))
				zebra_rib_fixup_system(rn);

			if (zvrf)
				zvrf->installs++;

			/*
			 * Notify route owner
			 *
			 * Note this is gated on this re actually being
			 * the selected.  It's possible that a re comes in
			 * is selected->installed, then another re comes
			 * in while this one is in flight to the kernel
			 * in that case this re is no longer the winner
			 * and we should not notify. Later re's will
			 * cause the winner to be shown.
			 *
			 * In this case the BETTER_ADMIN_WON message
			 * was already sent if the re is of a different
			 * protocol type.
			 */
			if (dest && re && re == dest->selected_fib) {
				if (zebra_router_notify_on_ack())
					zsend_route_notify_owner_ctx(ctx, ZAPI_ROUTE_INSTALLED);
				else {
					if (re) {
						if (CHECK_FLAG(re->flags, ZEBRA_FLAG_OFFLOADED))
							zsend_route_notify_owner_ctx(ctx,
										     ZAPI_ROUTE_INSTALLED);
						if (CHECK_FLAG(re->flags,
							       ZEBRA_FLAG_OFFLOAD_FAILED))
							zsend_route_notify_owner_ctx(ctx,
										     ZAPI_ROUTE_FAIL_INSTALL);
					}
				}
			}
		} else {
			if (re) {
				SET_FLAG(re->status, ROUTE_ENTRY_FAILED);
				UNSET_FLAG(re->status, ROUTE_ENTRY_INSTALLED);
				zebra_nhg_route_refused(re->nhe);
			} if (old_re)
				SET_FLAG(old_re->status, ROUTE_ENTRY_FAILED);
			if (re)
				zsend_route_notify_owner(
					rn, re, ZAPI_ROUTE_FAIL_INSTALL,
					info->afi, info->safi);

			zlog_warn("(%s:%u:%u)%pRN: Route install failed",
				  VRF_LOGNAME(vrf), dplane_ctx_get_vrf(ctx),
				  dplane_ctx_get_table(ctx), rn);
		}
		rib_answer_done(rn, dropped ? re : NULL);
		if (dest && re && re == dest->selected_fib && !dropped &&
		    status == ZEBRA_DPLANE_REQUEST_SUCCESS)
			zebra_redistribute_route(rn, ZEBRA_REDIST_TAKEN, re);
		else
			rib_redist_decide(rn);
	} else if (op == DPLANE_OP_ROUTE_DELETE) {
		rt_delete = true;
		if (re)
			SET_FLAG(re->status, ROUTE_ENTRY_FAILED);
		/*
		 * In the delete case, the zebra core datastructs were
		 * updated (or removed) at the time the delete was issued,
		 * so we're just notifying the route owner.
		 */
		if (status == ZEBRA_DPLANE_REQUEST_SUCCESS) {
			rib_node_lost(rn);
			if (re) {
				UNSET_FLAG(re->status, ROUTE_ENTRY_INSTALLED);
				UNSET_FLAG(re->status, ROUTE_ENTRY_FAILED);
			}
			rib_process_result_import_table_del(ctx);
			zsend_route_notify_owner_ctx(ctx, ZAPI_ROUTE_REMOVED);

			if (zvrf)
				zvrf->removals++;
		} else {
			if (re)
				SET_FLAG(re->status, ROUTE_ENTRY_FAILED);
			zsend_route_notify_owner_ctx(ctx,
						     ZAPI_ROUTE_REMOVE_FAIL);

			zlog_warn("(%s:%u:%u)%pRN: Route Deletion failure",
				  VRF_LOGNAME(vrf), dplane_ctx_get_vrf(ctx),
				  dplane_ctx_get_table(ctx), rn);
		}
		rib_redist_decide(rn);

		/*
		 * System routes are weird in that they
		 * allow multiple to be installed that match
		 * to the same prefix, so after we get the
		 * result we need to clean them up so that
		 * we can actually use them.
		 */
		if ((re && RIB_SYSTEM_ROUTE(re)) ||
		    (old_re && RIB_SYSTEM_ROUTE(old_re)))
			zebra_rib_fixup_system(rn);
	}

	zebra_rib_evaluate_rn_nexthops(rn, seq, rt_delete);
	if (re)
		UNSET_FLAG(re->status, ROUTE_ENTRY_SEND_NHT_REMOVAL);

	zebra_rib_evaluate_mpls(rn);
	rib_unclaimed_answered(rn);
done:

	if (rn)
		route_unlock_node(rn);
}

/*
 * Handle notification from async dataplane: the dataplane has detected
 * some change to a route, and notifies zebra so that the control plane
 * can reflect that change.
 */
static void rib_process_dplane_notify(struct zebra_dplane_ctx *ctx)
{
	struct route_node *rn = NULL;
	struct route_entry *re = NULL;
	struct vrf *vrf = vrf_lookup_by_id(dplane_ctx_get_vrf(ctx));
	struct nexthop *nexthop;
	rib_dest_t *dest;
	bool fib_changed = false;
	bool debug_p = IS_ZEBRA_DEBUG_DPLANE | IS_ZEBRA_DEBUG_RIB;
	int end_count;
	uint32_t tableid = dplane_ctx_get_table(ctx);

	/* Locate rn and re(s) from ctx */
	rn = rib_find_rn_from_ctx(ctx);
	if (rn == NULL) {
		if (debug_p) {
			zlog_debug("Failed to process dplane notification: no routes for (%s:%u:%u)%pRN (%s:%u:%u)%pFX",
				   VRF_LOGNAME(vrf), dplane_ctx_get_vrf(ctx), tableid, rn,
				   VRF_LOGNAME(vrf), dplane_ctx_get_vrf(ctx), tableid,
				   dplane_ctx_get_dest(ctx));
		}
		goto done;
	}

	dest = rib_dest_from_rnode(rn);

	if (debug_p)
		zlog_debug("(%s:%u:%u)%pRN Processing dplane notif ctx %p",
			   VRF_LOGNAME(vrf), dplane_ctx_get_vrf(ctx),
			   tableid, rn, ctx);

	/*
	 * Take a pass through the routes, look for matches with the context
	 * info.
	 */
	RNODE_FOREACH_RE(rn, re) {
		if (rib_route_match_ctx(re, ctx, false, true))
			break;
	}

	/* No match? Nothing we can do */
	if (re == NULL) {
		if (debug_p)
			zlog_debug(
				"(%s:%u:%u)%pRN Unable to process dplane notification: no entry for type %s",
				VRF_LOGNAME(vrf), dplane_ctx_get_vrf(ctx),
				tableid, rn,
				zebra_route_string(dplane_ctx_get_type(ctx)));

		goto done;
	}

	/* Ensure we clear the QUEUED flag */
	UNSET_FLAG(re->status, ROUTE_ENTRY_QUEUED);
	UNSET_FLAG(re->status, ROUTE_ENTRY_ROUTE_REPLACING);

	/* Is this a notification that ... matters? We mostly care about
	 * the route that is currently selected for installation; we may also
	 * get an un-install notification, and handle that too.
	 */
	if (re != dest->selected_fib) {
		/*
		 * If we need to, clean up after a delete that was part of
		 * an update operation.
		 */
		end_count = 0;
		for (ALL_NEXTHOPS_PTR(dplane_ctx_get_ng(ctx), nexthop)) {
			if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_FIB))
				end_count++;
		}

		/* If no nexthops or none installed, ensure that this re
		 * gets its 'installed' flag cleared.
		 */
		if (end_count == 0) {
			if (CHECK_FLAG(re->status, ROUTE_ENTRY_INSTALLED))
				UNSET_FLAG(re->status, ROUTE_ENTRY_INSTALLED);
			if (debug_p)
				zlog_debug(
					"(%s:%u:%u)%pRN dplane notif, uninstalled type %s route",
					VRF_LOGNAME(vrf),
					dplane_ctx_get_vrf(ctx),
					tableid, rn,
					zebra_route_string(
						dplane_ctx_get_type(ctx)));
		} else {
			/* At least report on the event. */
			if (debug_p)
				zlog_debug(
					"(%s:%u:%u)%pRN dplane notif, but type %s not selected_fib",
					VRF_LOGNAME(vrf),
					dplane_ctx_get_vrf(ctx),
					tableid, rn,
					zebra_route_string(
						dplane_ctx_get_type(ctx)));
		}
		goto done;
	} else {
		uint32_t flags = dplane_ctx_get_flags(ctx);

		if (CHECK_FLAG(flags, ZEBRA_FLAG_OFFLOADED)) {
			UNSET_FLAG(re->flags, ZEBRA_FLAG_OFFLOAD_FAILED);
			SET_FLAG(re->flags, ZEBRA_FLAG_OFFLOADED);
		}
		if (CHECK_FLAG(flags, ZEBRA_FLAG_OFFLOAD_FAILED)) {
			UNSET_FLAG(re->flags, ZEBRA_FLAG_OFFLOADED);
			SET_FLAG(re->flags, ZEBRA_FLAG_OFFLOAD_FAILED);
		}
		if (CHECK_FLAG(flags, ZEBRA_FLAG_TRAPPED))
			SET_FLAG(re->flags, ZEBRA_FLAG_TRAPPED);
	}

	/* Update zebra's nexthop FIB flags based on the context struct's
	 * nexthops.
	 */
	fib_changed = rib_update_re_from_ctx(re, rn, ctx);

	if (!fib_changed) {
		if (debug_p)
			zlog_debug(
				"(%s:%u:%u)%pRN dplane notification: rib_update returns FALSE",
				VRF_LOGNAME(vrf), dplane_ctx_get_vrf(ctx),
				tableid, rn);
	}

	if (!zebra_router_notify_on_ack()) {
		if (CHECK_FLAG(re->flags, ZEBRA_FLAG_OFFLOADED))
			zsend_route_notify_owner_ctx(ctx, ZAPI_ROUTE_INSTALLED);
		if (CHECK_FLAG(re->flags, ZEBRA_FLAG_OFFLOAD_FAILED))
			zsend_route_notify_owner_ctx(ctx,
						     ZAPI_ROUTE_FAIL_INSTALL);
	}

	/* Make any changes visible for lsp and nexthop-tracking processing */
	zebra_rib_evaluate_rn_nexthops(rn, zebra_router_get_next_sequence(),
				       false);

	zebra_rib_evaluate_mpls(rn);

done:
	if (rn)
		route_unlock_node(rn);
}

/*
 * The next hop of an EVPN route as bgpd named it: the tenant and the VTEP;
 * false for any other next hop. The tenant is not nh->vrf_id: the resolution
 * moves the next hop of a downstream VNI to the VRF of the VXLAN device.
 *
 * What a next hop resolved to is none either: it is a copy of the next hop of
 * another route with the router MAC of that moment, and changes with every
 * resolution. The other route holds the VTEP itself.
 */
static bool nexthop_evpn_named(const struct nexthop *nh, vrf_id_t *tenant, struct ipaddr *vtep_ip)
{
	if (nh->rparent || !CHECK_FLAG(nh->flags, NEXTHOP_FLAG_EVPN))
		return false;

	*tenant = nh->named_vrf_id;
	memset(vtep_ip, 0, sizeof(*vtep_ip));
	switch (nh->type) {
	case NEXTHOP_TYPE_IPV4_IFINDEX:
		vtep_ip->ipa_type = IPADDR_V4;
		vtep_ip->ipaddr_v4 = nh->gate.ipv4;
		return true;
	case NEXTHOP_TYPE_IPV6_IFINDEX:
		vtep_ip->ipa_type = IPADDR_V6;
		vtep_ip->ipaddr_v6 = nh->gate.ipv6;
		return true;
	case NEXTHOP_TYPE_IFINDEX:
	case NEXTHOP_TYPE_IPV4:
	case NEXTHOP_TYPE_IPV6:
	case NEXTHOP_TYPE_BLACKHOLE:
		break;
	}
	zlog_err("%s: unexpected EVPN nexthop type %u", __func__, nh->type);
	return false;
}

unsigned int rib_evpn_next_hop_paths(vrf_id_t vrf_id, const struct ipaddr *vtep,
				     const struct evpn_nh_holder *holder, struct ethaddr *rmac,
				     uint32_t *session)
{
	struct route_table *table;
	const struct route_entry *re;
	const struct nexthop *nh;
	struct zebra_vrf *zvrf;
	struct route_node *rn;
	struct ipaddr vtep_ip;
	unsigned int paths = 0;
	uint32_t number, newest = 0;
	const struct zebra_l3vni *zl3vni = zl3vni_from_vrf(vrf_id);
	vni_t l3vni = zl3vni ? zl3vni->vni : 0;
	const bool consumer = zevpn_consumer_in(vrf_id);
	vrf_id_t tenant;

	if (holder->vrf_id == VRF_UNKNOWN)
		return 1;

	table = zebra_vrf_lookup_table_with_table_id(family2afi(holder->p.family), SAFI_UNICAST,
						     holder->vrf_id, holder->table_id);
	/* a VRF that went left its table to the default one, which does not list it */
	zvrf = zebra_vrf_lookup_by_id(holder->vrf_id);
	if (!table && zvrf)
		table = zebra_router_find_table(zvrf, holder->table_id,
						family2afi(holder->p.family), SAFI_UNICAST);
	rn = table ? srcdest_rnode_lookup(table, &holder->p, NULL) : NULL;
	if (!rn)
		return 0;

	RNODE_FOREACH_RE (rn, re) {
		if (CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED) || !re->nhe ||
		    re->vrf_id != holder->vrf_id)
			continue;
		/* another client's route through bgpd's is no word of bgpd about it */
		number = zebra_evpn_owner(re->type, re->instance) ? re->session
								  : RIB_SESSION_KERNEL;
		for (ALL_NEXTHOPS(re->nhe->nhg, nh)) {
			if (!nexthop_evpn_named(nh, &tenant, &vtep_ip) || tenant != vrf_id ||
			    !ipaddr_is_same(&vtep_ip, vtep) ||
			    !evpn_way_holds(l3vni, consumer, nh->named_own.vni))
				continue;
			if (!paths++ || number > newest) {
				newest = number;
				if (rmac)
					*rmac = nh->rmac;
			}
		}
	}
	route_unlock_node(rn);
	if (session)
		*session = newest;
	return paths;
}

/*
 * The one rule for a tenant's EVPN next hops: the route to a prefix holds a
 * next hop as long as the RIB has an entry with it that names the L3VNI the
 * tenant has now. An event names the next hop, the RIB as it is now decides,
 * so the order and the number of the events do not matter, nor what the L3VNI
 * had before them.
 */
static void rib_evpn_next_hop_settle(vrf_id_t tenant, const struct ipaddr *vtep,
				     const struct evpn_nh_holder *holder)
{
	struct ethaddr rmac;
	uint32_t session = RIB_SESSION_KERNEL;

	if (rib_evpn_next_hop_paths(tenant, vtep, holder, &rmac, &session))
		zebra_vxlan_evpn_vrf_route_add(tenant, &rmac, vtep, holder, session);
	else
		zebra_vxlan_evpn_vrf_route_del(tenant, vtep, holder);
}

/* w is a word of bgpd: of an instance by its VNI and incarnation, or of a segment. */
static bool wq_evpn_is_bgpds(const struct wq_evpn_wrapper *w)
{
	return w->type != WQ_EVPN_WRAPPER_TYPE_NEXT_HOP && w->type != WQ_EVPN_WRAPPER_TYPE_LOOK &&
	       w->type != WQ_EVPN_WRAPPER_TYPE_NHT;
}

/*
 * Whether what bgpd said still means something: the EVPN VRF is selected as
 * it was, and the instance is the one the message named. That one can have
 * ended while the word waited, and the VNI can have another by now, also one
 * of the same name. What adds to it is not for one that was withdrawn since,
 * a delete always is. A next hop's L3VNI is asked where it is looked up.
 */
static bool wq_evpn_is_current(const struct wq_evpn_wrapper *w)
{
	const struct zebra_evpn *zevpn;

	if (w->selection != zebra_evpn_selection_number())
		return false;
	switch (w->type) {
	case WQ_EVPN_WRAPPER_TYPE_REM_MACIP:
	case WQ_EVPN_WRAPPER_TYPE_REM_VTEP:
	case WQ_EVPN_WRAPPER_TYPE_REMOTE_END:
	case WQ_EVPN_WRAPPER_TYPE_ES_WORD:
	case WQ_EVPN_WRAPPER_TYPE_ES_ROLE:
		zevpn = zebra_evpn_lookup(w->vni);
		if (!zevpn || zevpn->incarnation != w->incarnation)
			return false;
		return !w->add_p ||
		       (w->publication &&
			w->publication == zebra_evpn_publication(w->vni, w->incarnation));
	default:
		return true;
	}
}

/*
 * The looks at the routes that wait, by the number of the tenant's VRF. One
 * with work has an item in the queue. The number is all a look needs, it
 * outlives the VRF: routes in other tables name one that is gone.
 */
PREDECL_RBTREE_UNIQ(evpn_looks);

struct evpn_look {
	struct evpn_looks_item item;
	vrf_id_t tenant;
	/* EVPN_LOOK_*, see evpn_way_ask() */
	unsigned int work;
};

static int evpn_look_cmp(const struct evpn_look *a, const struct evpn_look *b)
{
	return numcmp(a->tenant, b->tenant);
}

DECLARE_RBTREE_UNIQ(evpn_looks, struct evpn_look, item, evpn_look_cmp);

static struct evpn_looks_head evpn_looks_wait = INIT_RBTREE_UNIQ(evpn_looks_wait);
/* an item WQ_EVPN_WRAPPER_TYPE_NHT is in the queue */
static bool nht_look_waits;

static void evpn_looks_free(struct evpn_looks_head *looks)
{
	struct evpn_look *look;

	while ((look = evpn_looks_pop(looks)))
		XFREE(MTYPE_EVPN_LOOK, look);
}

static const struct evpn_look *evpn_look_of(const struct evpn_looks_head *looks, vrf_id_t tenant)
{
	const struct evpn_look key = { .tenant = tenant };

	return evpn_looks_const_find(looks, &key);
}

/*
 * Whether one of looks is about the entry, which is in a table of the VRF that
 * table's look is of (NULL: none). A route of the tenant's own can go through a
 * gateway that another one leads to, so all of bgpd's there are looked at.
 * One on a group that a daemon or somebody outside owns is left alone: the
 * group is looked at, and tells its routes what they have to know.
 */
static bool evpn_look_means(const struct evpn_looks_head *looks, const struct evpn_look *table,
			    bool all, const struct route_entry *re)
{
	const struct evpn_look *look;
	const struct nexthop *nh;

	if (re->type != ZEBRA_ROUTE_BGP || CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED) ||
	    !re->nhe || PROTO_OWNED(re->nhe) ||
	    CHECK_FLAG(re->nhe->flags, NEXTHOP_GROUP_RECEIVED_FROM_EXTERNAL))
		return false;
	if (all || (table && CHECK_FLAG(table->work, EVPN_LOOK_TENANT)))
		return true;
	for (nh = re->nhe->nhg.nexthop; nh; nh = nh->next) {
		look = CHECK_FLAG(nh->flags, NEXTHOP_FLAG_EVPN_NAMED)
			       ? evpn_look_of(looks, nh->named_vrf_id)
			       : NULL;
		if (look && CHECK_FLAG(look->work, EVPN_LOOK_TENANT))
			return true;
	}
	return false;
}

static void evpn_looks_run(const struct evpn_looks_head *looks);

/*
 * The item at node has its turn. The looks right behind it are run with it, one
 * walk for all: many instances that change at once ask one behind the other.
 * What waits is taken in front of the walk, so whatever is asked for from here
 * on gets an item of its own. An item whose look was taken with an earlier one
 * finds nothing.
 */
static void process_evpn_look(struct listnode *node)
{
	struct evpn_looks_head looks = INIT_RBTREE_UNIQ(looks);
	const struct wq_evpn_wrapper *w;
	struct evpn_look *look;

	for (; node; node = listnextnode(node)) {
		w = listgetdata(node);
		if (w->type != WQ_EVPN_WRAPPER_TYPE_LOOK)
			break;
		look = evpn_looks_find(&evpn_looks_wait,
				       &(struct evpn_look){ .tenant = w->vrf_id });
		if (!look)
			continue;
		evpn_looks_del(&evpn_looks_wait, look);
		evpn_looks_add(&looks, look);
		if (IS_ZEBRA_DEBUG_RIB_DETAILED)
			zlog_debug("%s: routes that name VRF %u, work 0x%x", __func__,
				   look->tenant, look->work);
	}
	if (evpn_looks_count(&looks))
		evpn_looks_run(&looks);
	evpn_looks_free(&looks);
}

/*
 * Process a node from the EVPN/VXLAN subqueue.
 */
static void process_subq_evpn(struct listnode *lnode)
{
	struct wq_evpn_wrapper *w;

	/* In general, the list node points to a wrapper object
	 * holding the info necessary to make some update.
	 */
	w = listgetdata(lnode);
	if (!w)
		return;

	if (wq_evpn_is_bgpds(w) && !wq_evpn_is_current(w)) {
		/* that state ended with the selection or the instance */
		if (IS_ZEBRA_DEBUG_RIB_DETAILED)
			zlog_debug("%s: remote EVPN %s of VNI %u of an earlier instance, announcement or EVPN VRF dropped",
				   __func__, w->add_p ? "add" : "delete", w->vni);
	} else if (w->type == WQ_EVPN_WRAPPER_TYPE_NEXT_HOP) {
		const struct evpn_nh_holder holder = { .p = w->prefix,
						       .vrf_id = w->rib_vrf_id,
						       .table_id = w->rib_table_id };

		rib_evpn_next_hop_settle(w->vrf_id, &w->ip, &holder);
	} else if (w->type == WQ_EVPN_WRAPPER_TYPE_LOOK) {
		process_evpn_look(lnode);
	} else if (w->type == WQ_EVPN_WRAPPER_TYPE_NHT) {
		/* whatever is asked for from here on gets an item of its own */
		nht_look_waits = false;
		zebra_rnh_look_at_all();
	} else if (w->type == WQ_EVPN_WRAPPER_TYPE_VRFROUTE) {
		/* bgpd's own hold on it, for a segment: no table of the RIB */
		struct evpn_nh_holder holder = { .p = w->prefix, .vrf_id = VRF_UNKNOWN };

		if (w->add_p)
			zebra_vxlan_evpn_l3vni_nh_add(w->vni, w->tenancy, &w->macaddr, &w->ip,
						      &holder, w->session);
		else
			zebra_vxlan_evpn_l3vni_nh_del(w->vni, w->tenancy, &w->ip, &holder);
	} else if (w->type == WQ_EVPN_WRAPPER_TYPE_REM_ES) {
		if (w->add_p)
			zebra_evpn_remote_es_add(&w->esi, &w->ip, w->flags, w->session);
		else
			zebra_evpn_remote_es_del(&w->esi, &w->ip, w->session);
	} else if (w->type == WQ_EVPN_WRAPPER_TYPE_REM_MACIP) {
		uint16_t ipa_len = 0;

		if (w->ip.ipa_type == IPADDR_V4)
			ipa_len = IPV4_MAX_BYTELEN;
		else if (w->ip.ipa_type == IPADDR_V6)
			ipa_len = IPV6_MAX_BYTELEN;

		if (w->add_p)
			zebra_evpn_rem_macip_add(w->vni, &w->macaddr, ipa_len, &w->ip, w->flags,
						 w->arp_nd, w->seq, &w->vtep_ip, &w->esi,
						 &w->peer_vtep, w->session);
		else
			zebra_evpn_rem_macip_del(w->vni, &w->macaddr, ipa_len, &w->ip, &w->vtep_ip,
						 w->session);
	} else if (w->type == WQ_EVPN_WRAPPER_TYPE_REM_VTEP) {
		if (w->add_p)
			zebra_vxlan_remote_vtep_add(w->vrf_id, w->vni, &w->vtep_ip, w->flags,
						    w->session);
		else
			zebra_vxlan_remote_vtep_del(w->vrf_id, w->vni, &w->vtep_ip);
	} else if (w->type == WQ_EVPN_WRAPPER_TYPE_REMOTE_END) {
		zebra_evpn_remote_end_vni(w->vni, w->session);
	} else if (w->type == WQ_EVPN_WRAPPER_TYPE_ES_WORD) {
		zebra_evpn_es_word_said(w->vni, &w->esi, w->add_p ? &w->word : NULL, w->session);
	} else if (w->type == WQ_EVPN_WRAPPER_TYPE_ES_ROLE) {
		zebra_evpn_es_role_said(w->vni, &w->esi, w->df_number, w->df_word, w->df_count,
					w->session);
	} else if (w->type == WQ_EVPN_WRAPPER_TYPE_ES_PORT) {
		zebra_evpn_es_port_said(&w->esi, &w->es_port, w->session);
	}

	wq_evpn_free(w);
}

/*
 * Process the nexthop-group workqueue subqueue
 */
static void process_subq_nhg(struct listnode *lnode)
{
	struct nhg_ctx *ctx;
	struct nhg_hash_entry *nhe, *newnhe;
	struct wq_nhg_wrapper *w;
	bool deleted;
	uint8_t qindex = META_QUEUE_NHG;

	w = listgetdata(lnode);

	if (!w)
		return;

	/* Two types of object - an update from the local kernel, or
	 * an nhg update from a daemon.
	 */
	if (w->type == WQ_NHG_WRAPPER_TYPE_CTX) {
		ctx = w->u.ctx;

		if (IS_ZEBRA_DEBUG_RIB_DETAILED)
			zlog_debug(
				"NHG Context id=%u dequeued from sub-queue %s",
				ctx->id, subqueue2str(qindex));


		/* Process nexthop group updates coming 'up' from the OS */
		nhg_ctx_process(ctx);

	} else if (w->type == WQ_NHG_WRAPPER_TYPE_NHG) {
		nhe = w->u.nhe;

		if (IS_ZEBRA_DEBUG_RIB_DETAILED)
			zlog_debug("NHG %u dequeued from sub-queue %s", nhe->id,
				   subqueue2str(qindex));

		/* Process incoming nhg update, probably from a proto daemon */
		if (w->deletion) {
			/*
			 * Delete the received nhg id
			 */
			deleted = zebra_nhg_proto_del(nhe->id, nhe->type);
			zsend_nhg_notify(nhe->type, nhe->zapi_instance, nhe->zapi_session, nhe->id,
					 deleted ? ZAPI_NHG_REMOVED : ZAPI_NHG_REMOVE_FAIL);

		} else {
			newnhe = zebra_nhg_proto_add(nhe->id, nhe->type, nhe->zapi_instance,
						     nhe->zapi_session, nhe->session, &nhe->nhg, 0);
			/*
			 * Its session can have ended meanwhile, with graceful
			 * restart: a route that waits needs the group, nobody
			 * else has it.
			 */
			if (newnhe && !zserv_session_is_open(nhe->session))
				zebra_nhg_proto_ends(newnhe);

			/* Report error to daemon via ZAPI */
			if (newnhe == NULL)
				zsend_nhg_notify(nhe->type, nhe->zapi_instance,
						 nhe->zapi_session, nhe->id,
						 ZAPI_NHG_FAIL_INSTALL);
		}

		/* Free temp nhe - we own that memory. */
		zebra_nhg_free(nhe);
	}

	XFREE(MTYPE_WQ_WRAPPER, w);
}

static void process_subq_early_label(struct listnode *lnode)
{
	struct wq_label_wrapper *w = listgetdata(lnode);
	struct zebra_vrf *zvrf;

	if (!w)
		return;

	zvrf = zebra_vrf_lookup_by_id(w->vrf_id);
	if (!zvrf) {
		XFREE(MTYPE_WQ_WRAPPER, w);
		return;
	}

	switch (w->type) {
	case WQ_LABEL_FTN_UNINSTALL:
		zebra_mpls_ftn_uninstall(zvrf, w->ltype, &w->p, w->route_type,
					 w->route_instance);
		break;
	case WQ_LABEL_LABELS_PROCESS:
		zebra_mpls_zapi_labels_process(w->add_p, w->replace_p, zvrf, &w->zl, &w->by);
		break;
	}

	XFREE(MTYPE_WQ_WRAPPER, w);
}

static void process_subq_route(struct listnode *lnode, uint8_t qindex)
{
	struct route_node *rnode = NULL;
	rib_dest_t *dest = NULL;
	struct zebra_vrf *zvrf = NULL;

	rnode = listgetdata(lnode);
	dest = rib_dest_from_rnode(rnode);
	assert(dest);

	zvrf = rib_dest_vrf(dest);

	rib_process(rnode);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED) {
		struct route_entry *re = NULL;

		/*
		 * rib_process may have freed the dest
		 * as part of the garbage collection.  Let's
		 * prevent stupidity from happening.
		 */
		dest = rib_dest_from_rnode(rnode);
		if (dest)
			re = re_list_first(&dest->routes);

		zlog_debug("(%s:%u:%u)%pRN rn %p dequeued from sub-queue %s",
			   zvrf_name(zvrf), zvrf_id(zvrf), re ? re->table : 0,
			   rnode, rnode, subqueue2str(qindex));
	}

	route_unlock_node(rnode);
}

static void rib_re_nhg_free(struct route_entry *re)
{
	if (re->nhe && re->nhe_id) {
		assert(re->nhe->id == re->nhe_id);
		route_entry_update_nhe(re, NULL);
	} else if (re->nhe)
		zebra_nhg_free(re->nhe);

	/*
	 * Clean up nhe_received if it wasn't already cleared by
	 * route_entry_update_nhe above. This happens when nhe_received
	 * points to a different NHG than nhe (e.g., after route resolution).
	 */
	if (re->nhe_received) {
		zebra_nhg_decrement_ref(re->nhe_received);
		re->nhe_received = NULL;
	}
}

PREDECL_DLIST(early_kernels);

struct zebra_early_route {
	/* in the list of the kernel's own routes in the queue, up to when it is worked on */
	struct early_kernels_item kernels_item;
	afi_t afi;
	safi_t safi;
	struct prefix p;
	struct prefix_ipv6 src_p;
	bool src_p_provided;
	struct route_entry *re;
	struct nhg_hash_entry *re_nhe;
	bool startup;
	bool deletion;
	bool fromkernel;
	bool replace;
	/* the kernel dropped it meanwhile, its delete waits behind it */
	bool dropped;
	/* the delete is for the entry given then, and for no later one. 0: for any */
	uint64_t of_given_at;
	/* a deletion that names the leaf it is about, the session that did (re->session) */
	struct nexthop *leaf;
};

DECLARE_DLIST(early_kernels, struct zebra_early_route, kernels_item);
static struct early_kernels_head early_kernels = INIT_DLIST(early_kernels);

static void early_route_leaves_queue(struct zebra_early_route *ere)
{
	if (early_kernels_anywhere(ere))
		early_kernels_del(&early_kernels, ere);
}

static void early_route_memory_free(struct zebra_early_route *ere)
{
	early_route_leaves_queue(ere);
	if (ere->re_nhe)
		zebra_nhg_free(ere->re_nhe);
	if (ere->leaf)
		nexthop_free(ere->leaf);

	zebra_rib_route_entry_free(ere->re);
	XFREE(MTYPE_WQ_WRAPPER, ere);
}

/* The table gets a route of the VRF, see struct rib_table_info. */
static void rib_table_route_enters(struct route_table *table, vrf_id_t vrf_id)
{
	struct rib_table_info *info = rib_table_info(table);

	if (!info->has_routes)
		info->routes_vrf = vrf_id;
	else if (info->routes_vrf != vrf_id)
		info->has_several_vrfs = true;
	info->has_routes = true;
}

static void process_subq_early_route_add(struct zebra_early_route *ere)
{
	struct route_entry *re = ere->re;
	struct route_table *table;
	struct nhg_hash_entry *nhe = NULL;
	struct route_node *rn;
	struct route_entry *same = NULL, *first_same = NULL, *old;
	int same_count = 0;
	rib_dest_t *dest;

	/* Lookup table.  */
	table = zebra_vrf_get_table_with_table_id(ere->afi, ere->safi,
						  re->vrf_id, re->table);
	if (!table) {
		early_route_memory_free(ere);
		return;
	}

	if (re->nhe_id > 0) {
		nhe = zebra_nhg_lookup_id(re->nhe_id);

		if (!nhe) {
			/*
			 * We've received from the kernel a nexthop id
			 * that we don't have saved yet.  More than likely
			 * it has not been processed and is on the
			 * queue to be processed.  Let's stop what we
			 * are doing and cause the meta q to be processed
			 * storing this for later.
			 *
			 * This is being done this way because zebra
			 * runs with the assumption t
			 */
			flog_err(
				EC_ZEBRA_TABLE_LOOKUP_FAILED,
				"Zebra failed to find the nexthop hash entry for id=%u in a route entry %pFX",
				re->nhe_id, &ere->p);

			early_route_memory_free(ere);
			return;
		}
	} else {
		/* Lookup nhe from route information */
		nhe = zebra_nhg_rib_find_nhe(ere->re_nhe, ere->afi);
		if (!nhe) {
			char buf2[PREFIX_STRLEN] = "";

			flog_err(
				EC_ZEBRA_TABLE_LOOKUP_FAILED,
				"Zebra failed to find or create a nexthop hash entry for %pFX%s%s",
				&ere->p, ere->src_p_provided ? " from " : "",
				ere->src_p_provided
					? prefix2str(&ere->src_p, buf2,
						     sizeof(buf2))
					: "");

			early_route_memory_free(ere);
			return;
		}
	}

	/*
	 * Attach the re to the nhe's nexthop group.
	 *
	 * TODO: This will need to change when we start getting IDs from upper
	 * level protocols, as the refcnt might be wrong, since it checks
	 * if old_id != new_id.
	 */
	route_entry_update_nhe(re, nhe);
	route_entry_update_original_nhe(re, nhe);

	/* Make it sure prefixlen is applied to the prefix. */
	apply_mask(&ere->p);
	if (ere->src_p_provided)
		apply_mask_ipv6(&ere->src_p);

	/* Lookup route node.*/
	rn = srcdest_rnode_get(table, &ere->p,
			       ere->src_p_provided ? &ere->src_p : NULL);

	/*
	 * If same type of route are installed, treat it as a implicit
	 * withdraw. If the user has specified the No route replace semantics
	 * for the install don't do a route replace.
	 */
	RNODE_FOREACH_RE (rn, same) {
		if (CHECK_FLAG(same->status, ROUTE_ENTRY_REMOVED)) {
			same_count++;
			continue;
		}

		/* Compare various route_entry properties */
		if (rib_compare_routes(re, same, ere->replace)) {
			same_count++;

			if (first_same == NULL)
				first_same = same;
		}
	}

	same = first_same;

	if (!ere->startup && (re->flags & ZEBRA_FLAG_SELFROUTE) && zrouter.zav.asic_offloaded) {
		struct route_entry *entry;

		if (!same) {
			if (IS_ZEBRA_DEBUG_RIB)
				zlog_debug(
					"prefix: (%s:%u:%u)%pRN is a self route where we do not have an entry for it.  Dropping this update, it's useless",
					vrf_id_to_name(re->vrf_id), re->vrf_id, re->table, rn);
			/*
			 * We are not on startup, this is a self route
			 * and we have asic offload.  Which means
			 * we are getting a callback for a entry
			 * that was already deleted to the kernel
			 * but an earlier response was just handed
			 * back.  Drop it on the floor
			 */
			early_route_memory_free(ere);
			return;
		}

		RNODE_FOREACH_RE (rn, entry) {
			if (CHECK_FLAG(entry->status, ROUTE_ENTRY_REMOVED))
				continue;

			if (entry->type != ere->re->type)
				continue;

			/*
			 * If we have an entry that is changed but un
			 * processed and not a self route, then
			 * we should just drop this new self route
			 */
			if (CHECK_FLAG(entry->status, ROUTE_ENTRY_CHANGED) &&
			    !(entry->flags & ZEBRA_FLAG_SELFROUTE)) {
				early_route_memory_free(ere);
				return;
			}
		}
	}

	/* the kernel's echo knows of no gateway, and what is sent for it has to say it */
	if (same && re->session == RIB_SESSION_KERNEL)
		SET_FLAG(re->flags, CHECK_FLAG(same->flags, ZEBRA_FLAG_GATEWAY_SOURCE));
	if (same)
		re->session = rib_session_in_place_of(re->session, same->session);
	re->left = rib_is_restored(re) && (ere->startup || (same && same->left));

	/* Set default distance by route type. */
	if (re->distance == 0) {
		if (same && !zebra_router_notify_on_ack())
			re->distance = same->distance;
		else
			re->distance = route_distance(re->type);
	}

	if (re->metric == ROUTE_INSTALLATION_METRIC &&
	    CHECK_FLAG(re->flags, ZEBRA_FLAG_SELFROUTE)) {
		if (same && !zebra_router_notify_on_ack())
			re->metric = same->metric;
		else
			re->metric = 0;
	}

	/* If this route is kernel/connected route, notify the dataplane. */
	if (RIB_SYSTEM_ROUTE(re)) {
		/* Notify dataplane */
		dplane_sys_route_add(rn, re);
	}

	/* Link new re to node.*/
	if (IS_ZEBRA_DEBUG_RIB) {
		rnode_debug(rn, re->vrf_id,
			    "Inserting route rn %p, re %p (%s/%s/%s) existing %p, same_count %d",
			    rn, re, zebra_route_string(re->type),
			    afi2str(ere->afi), safi2str(ere->safi), same,
			    same_count);

		if (IS_ZEBRA_DEBUG_RIB_DETAILED)
			route_entry_dump(
				&ere->p,
				ere->src_p_provided ? &ere->src_p : NULL, re);
	}

	SET_FLAG(re->status, ROUTE_ENTRY_CHANGED);
	rib_table_route_enters(table, re->vrf_id);
	rib_addnode(rn, re);

	dest = rib_dest_from_rnode(rn);
	/*
	 * Free the implicit route. That of an address takes the place of every
	 * one the kernel has for the interface.
	 */
	RNODE_FOREACH_RE (rn, old) {
		if (old == re || CHECK_FLAG(old->status, ROUTE_ENTRY_REMOVED))
			continue;
		if (old != same && !(CHECK_FLAG(old->status, ROUTE_ENTRY_KERNEL_CONNECTED) &&
				     rib_compare_routes(re, old, ere->replace)))
			continue;

		if (dest && old == dest->selected_fib)
			SET_FLAG(old->status, ROUTE_ENTRY_ROUTE_REPLACING);

		rib_delnode(rn, old);
	}

	/* See if we can remove some RE entries that are queued for
	 * removal, but won't be considered in rib processing.
	 */
	RNODE_FOREACH_RE_SAFE (rn, re, same) {
		if (CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED)) {
			/* If the route was used earlier, must retain it. */
			if (dest && re == dest->selected_fib)
				continue;
			/* rib_process() knows whether it has to wait */
			if (re->unclaimed)
				continue;

			if (IS_ZEBRA_DEBUG_RIB)
				rnode_debug(rn, re->vrf_id,
					    "rn %p, removing unneeded re %p",
					    rn, re);

			rib_unlink(rn, re);
		}
	}

	route_unlock_node(rn);
	if (ere->re_nhe)
		zebra_nhg_free(ere->re_nhe);
	XFREE(MTYPE_WQ_WRAPPER, ere);
}

/*
 * Whether the route goes to leaf and nowhere else. One address can be the leaf
 * of two tenants or behind two VNIs, so all that names an EVPN next hop has to
 * be the same: VTEP, tenant, VNI and router MAC. The MAC because a map of the
 * client can have given the route by another leaf this address, and the MAC
 * stayed that leaf's. A route whose leaf changed it meanwhile stays until the
 * client is complete. The weight and the device are no names.
 */
static bool route_goes_to_leaf_only(const struct route_entry *re, const struct nexthop *leaf)
{
	const struct nexthop *nh = re->nhe->nhg.nexthop;
	const struct interface *svi;
	struct nexthop *said;
	bool same;

	if (!nh || nh->next)
		return false;
	/* the kernel tells no VNI: by a tenant's SVI it is the tenant's own */
	if (re->session == RIB_SESSION_KERNEL) {
		svi = zebra_vxlan_l3vni_svi(leaf->named_vrf_id, leaf->named_own.vni);
		return svi && !leaf->nh_label && nh->ifindex == svi->ifindex &&
		       nh->vrf_id == svi->vrf->vrf_id && nh->type == leaf->type &&
		       !nexthop_g_addr_cmp(nh->type, &nh->gate, &leaf->gate);
	}
	if (!CHECK_FLAG(nh->flags, NEXTHOP_FLAG_EVPN))
		return false;

	/* as the client said it, without what zebra chose to reach it */
	said = nexthop_dup_no_recurse(nh, NULL);
	said->vrf_id = said->named_vrf_id;
	said->weight = leaf->weight;
	said->tunnel_src_status = NEXTHOP_TUNNEL_SRC_NONE;
	memset(&said->tunnel_src, 0, sizeof(said->tunnel_src));
	memset(&said->rmap_src, 0, sizeof(said->rmap_src));
	same = nexthop_same_no_ifindex(said, leaf) && !memcmp(&said->rmac, &leaf->rmac, ETH_ALEN);
	nexthop_free(said);
	return same;
}

/*
 * Whether the deletion is about the route. One that names a leaf is a word
 * about what goes to that leaf: the session's own route is meant in any case,
 * one an earlier session left, or the kernel had, only if it goes nowhere else.
 */
static bool early_route_delete_means(const struct zebra_early_route *ere,
				     const struct route_entry *re)
{
	return !ere->leaf || re->session >= ere->re->session ||
	       route_goes_to_leaf_only(re, ere->leaf);
}

static void process_subq_early_route_delete(struct zebra_early_route *ere)
{
	struct route_table *table;
	struct route_node *rn;
	struct route_entry *re;
	struct route_entry *fib = NULL;
	struct route_entry *same = NULL;
	struct nexthop *rtnh;
	char buf2[INET6_ADDRSTRLEN];
	rib_dest_t *dest;

	if (ere->src_p_provided)
		assert(!ere->src_p.prefixlen || ere->afi == AFI_IP6);

	/* Lookup table.  */
	table = zebra_vrf_lookup_table_with_table_id(
		ere->afi, ere->safi, ere->re->vrf_id, ere->re->table);
	if (!table) {
		early_route_memory_free(ere);
		return;
	}

	/* Apply mask. */
	apply_mask(&ere->p);
	if (ere->src_p_provided)
		apply_mask_ipv6(&ere->src_p);

	/* Lookup route node. */
	rn = srcdest_rnode_lookup(table, &ere->p,
				  ere->src_p_provided ? &ere->src_p : NULL);
	if (!rn) {
		if (IS_ZEBRA_DEBUG_RIB) {
			char src_buf[PREFIX_STRLEN];
			struct vrf *vrf = vrf_lookup_by_id(ere->re->vrf_id);

			if (ere->src_p_provided && ere->src_p.prefixlen)
				prefix2str(&ere->src_p, src_buf,
					   sizeof(src_buf));
			else
				src_buf[0] = '\0';

			zlog_debug("(%s:%u:%u)%pRN%s%s doesn't exist in rib",
				   vrf ? vrf->name : "Unknown", ere->re->vrf_id,
				   ere->re->table, rn,
				   (src_buf[0] != '\0') ? " from " : "", src_buf);
		}
		early_route_memory_free(ere);
		return;
	}

	dest = rib_dest_from_rnode(rn);
	fib = dest->selected_fib;
	if (ere->fromkernel && CHECK_FLAG(ere->re->flags, ZEBRA_FLAG_SELFROUTE))
		rib_node_lost(rn);

	struct nexthop *nh = NULL;

	if (ere->re_nhe)
		nh = ere->re_nhe->nhg.nexthop;

	/* Lookup same type route. */
	RNODE_FOREACH_RE (rn, re) {
		if (CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
			continue;

		if (ere->of_given_at && re->given_at != ere->of_given_at)
			continue;
		if (re->type != ere->re->type)
			continue;
		if (re->instance != ere->re->instance)
			continue;
		if (CHECK_FLAG(re->flags, ZEBRA_FLAG_RR_USE_DISTANCE) &&
		    ere->re->distance != re->distance)
			continue;
		if (!early_route_delete_means(ere, re))
			continue;

		if ((re->type == ZEBRA_ROUTE_KERNEL || re->type == ZEBRA_ROUTE_STATIC) &&
		    re->metric != ere->re->metric)
			continue;
		/* the kernel deletes the one of a metric, and none of an address */
		if (re->type == ZEBRA_ROUTE_CONNECT &&
		    (ere->fromkernel != !!CHECK_FLAG(re->status, ROUTE_ENTRY_KERNEL_CONNECTED) ||
		     (ere->fromkernel && re->metric != ere->re->metric)))
			continue;
		if ((re->type == ZEBRA_ROUTE_CONNECT ||
		     re->type == ZEBRA_ROUTE_LOCAL) &&
		    (rtnh = re->nhe->nhg.nexthop) &&
		    rtnh->type == NEXTHOP_TYPE_IFINDEX && nh) {
			if (rtnh->ifindex != nh->ifindex)
				continue;
			same = re;
			break;
		}

		/* Make sure that the route found has the same gateway. */
		if (ere->re->nhe_id && re->nhe_id == ere->re->nhe_id) {
			same = re;
			break;
		}

		if (nh == NULL) {
			same = re;
			break;
		}
		for (ALL_NEXTHOPS(re->nhe->nhg, rtnh)) {
			/*
			 * No guarantee all kernel send nh with labels
			 * on delete.
			 */
			if (nexthop_same_no_labels(rtnh, nh)) {
				same = re;
				break;
			}
		}

		if (same)
			break;
	}
	/*
	 * If same type of route can't be found and this message is from
	 * kernel.
	 */
	if (!same) {
		/*
		 * In the past(HA!) we could get here because
		 * we were receiving a route delete from the
		 * kernel and we're not marking the proto
		 * as coming from it's appropriate originator.
		 * Now that we are properly noticing the fact
		 * that the kernel has deleted our route we
		 * are not going to get called in this path
		 * I am going to leave this here because
		 * this might still work this way on non-linux
		 * platforms as well as some weird state I have
		 * not properly thought of yet.
		 * If we can show that this code path is
		 * dead then we can remove it.
		 */
		if (fib && CHECK_FLAG(ere->re->flags, ZEBRA_FLAG_SELFROUTE)) {
			if (IS_ZEBRA_DEBUG_RIB) {
				rnode_debug(
					rn, ere->re->vrf_id,
					"rn %p, re %p (%s) was deleted from kernel, adding",
					rn, fib, zebra_route_string(fib->type));
			}
			if (zebra_router_allow_delete() || CHECK_FLAG(dest->flags, MQ_BIT_MASK)) {
				UNSET_FLAG(fib->status, ROUTE_ENTRY_INSTALLED);
				/* Unset flags. */
				for (rtnh = fib->nhe->nhg.nexthop; rtnh;
				     rtnh = rtnh->next)
					UNSET_FLAG(rtnh->flags,
						   NEXTHOP_FLAG_FIB);

				/*
				 * This is a non FRR route
				 * as such we should mark
				 * it as deleted
				 */
				dest->selected_fib = NULL;
			} else {
				UNSET_FLAG(fib->status, ROUTE_ENTRY_INSTALLED);
				SET_FLAG(fib->status, ROUTE_ENTRY_SEND_NHT_REMOVAL);
				/*
				 * This means someone else, other than Zebra,
				 * has deleted a Zebra router from the kernel.
				 * We will add it back
				 */
				rib_install_kernel(rn, fib, NULL);
			}
		} else {
			if (IS_ZEBRA_DEBUG_RIB) {
				if (nh)
					rnode_debug(
						rn, ere->re->vrf_id,
						"via %s ifindex %d type %d doesn't exist in rib",
						inet_ntop(afi2family(ere->afi),
							  &nh->gate, buf2,
							  sizeof(buf2)),
						nh->ifindex, ere->re->type);
				else
					rnode_debug(
						rn, ere->re->vrf_id,
						"type %d doesn't exist in rib",
						ere->re->type);
			}
			route_unlock_node(rn);
			early_route_memory_free(ere);
			return;
		}
	} else {
		if (ere->fromkernel && CHECK_FLAG(ere->re->flags, ZEBRA_FLAG_SELFROUTE) &&
		    !zebra_router_allow_delete()) {
			UNSET_FLAG(same->status, ROUTE_ENTRY_INSTALLED);
			SET_FLAG(same->status, ROUTE_ENTRY_SEND_NHT_REMOVAL);
			rib_install_kernel(rn, same, NULL);
			route_unlock_node(rn);

			early_route_memory_free(ere);
			return;
		}

		/* Notify dplane if system route changes */
		if (RIB_SYSTEM_ROUTE(re))
			dplane_sys_route_del(rn, same);

		rib_delnode(rn, same);
	}

	route_unlock_node(rn);

	early_route_memory_free(ere);
}

/*
 * When FRR receives a route we need to match the route up to
 * nexthop groups.  That we also may have just received
 * place the data on this queue so that this work of finding
 * the nexthop group entries for the route entry is always
 * done after the nexthop group has had a chance to be processed
 */
static void process_subq_early_route(struct listnode *lnode)
{
	struct zebra_early_route *ere = listgetdata(lnode);

	early_route_leaves_queue(ere);
	if (ere->deletion)
		process_subq_early_route_delete(ere);
	else
		process_subq_early_route_add(ere);
}

struct meta_q_gr_run {
	afi_t afi;
	vrf_id_t vrf_id;
	uint8_t proto;
	uint16_t instance;
	int64_t stale_up_to;
	/* the stale time that is over (client_gr_info), 0: a sweep of routes */
	uint64_t stale_over;
	/* of no client: the groups that are ending (zebra_nhg_settle()) */
	bool groups;
};

static void process_subq_gr_run(struct listnode *lnode)
{
	struct meta_q_gr_run *gr_run = listgetdata(lnode);

	if (gr_run->groups)
		zebra_nhg_settle();
	else
		zebra_gr_process_client(gr_run->afi, gr_run->vrf_id, gr_run->proto,
					gr_run->instance, gr_run->stale_up_to, gr_run->stale_over);

	XFREE(MTYPE_WQ_WRAPPER, gr_run);
}

static void process_subq_finished_startup(struct listnode *lnode)
{
	void *data = listgetdata(lnode);

	XFREE(MTYPE_WQ_WRAPPER, data);
	/* events go on for a while after zebra was told to end */
	if (!zebra_router_in_shutdown())
		zebra_main_router_started();
}

/* An item left the meta queue: there is room for the client that waits. */
static void meta_queue_item_gone(struct meta_queue *mq)
{
	mq->size--;
	zserv_wake_waiting();
}

/*
 * Examine the specified subqueue; process one entry and return 1 if
 * there is a node, return 0 otherwise.
 */
static unsigned int process_subq(struct list *subq,
				 enum meta_queue_indexes qindex)
{
	struct listnode *lnode = listhead(subq);

	if (!lnode)
		return 0;

	switch (qindex) {
	case META_QUEUE_EVPN:
		process_subq_evpn(lnode);
		break;
	case META_QUEUE_NHG:
		process_subq_nhg(lnode);
		break;
	case META_QUEUE_EARLY_ROUTE:
		process_subq_early_route(lnode);
		break;
	case META_QUEUE_EARLY_LABEL:
		process_subq_early_label(lnode);
		break;
	case META_QUEUE_CONNECTED:
	case META_QUEUE_KERNEL:
	case META_QUEUE_STATIC:
	case META_QUEUE_NOTBGP:
	case META_QUEUE_BGP:
	case META_QUEUE_OTHER:
		process_subq_route(lnode, qindex);
		break;
	case META_QUEUE_GR_RUN:
		process_subq_gr_run(lnode);
		break;
	case META_QUEUE_FINISHED_STARTUP:
		process_subq_finished_startup(lnode);
		break;
	}
	frrtrace(1, frr_zebra, rib_process_subq_dequeue, qindex);
	list_delete_node(subq, lnode);

	return 1;
}

/* The meta queue stopped since the dataplane had too much in front of it or behind it. */
static bool meta_queue_blocked;

/*
 * The dataplane has too much in front of it, or too much of what it has done
 * waits for this thread: each has its context until then. Neither lasts, the
 * dataplane takes the first and rib_process_dplane_results() the second. That
 * has an event of its own and waits for nothing in the meta queue.
 */
static bool meta_queue_waits(void)
{
	return dplane_get_in_queue_len() > dplane_get_in_queue_limit() ||
	       zebra_rib_dplane_results_count() > ZEBRA_DPLANE_RESULTS_MAX;
}

/*
 * The dataplane handed back what is done, so it took work from its queue:
 * a meta queue that waits for that goes on now, not when its timer ends.
 */
static void meta_queue_resume(void)
{
	if (!meta_queue_blocked || meta_queue_waits())
		return;

	/* not one that is plugged */
	if (!work_queue_is_scheduled(zrouter.ribq))
		return;
	/* once: its turn must not move behind each further result */
	meta_queue_blocked = false;
	event_cancel(&zrouter.ribq->event);
	event_add_event(zrouter.master, work_queue_run, zrouter.ribq, 0, &zrouter.ribq->event);
}

/* Dispatch the meta queue by picking and processing the next node from
 * a non-empty sub-queue with lowest priority. wq is equal to zebra->ribq and
 * data is pointed to the meta queue structure.
 */
static wq_item_status meta_queue_process(struct work_queue *dummy, void *data)
{
	struct meta_queue *mq = data;
	unsigned i;

	/* Ensure there's room for more dataplane updates */
	if (meta_queue_waits()) {
		if (IS_ZEBRA_DEBUG_RIB_DETAILED)
			zlog_debug("rib queue: dplane queue len %u, limit %u, results %u, retrying",
				   dplane_get_in_queue_len(), dplane_get_in_queue_limit(),
				   zebra_rib_dplane_results_count());

		/* Ensure that the meta-queue is actually enqueued */
		if (work_queue_empty(zrouter.ribq))
			work_queue_add(zrouter.ribq, zrouter.mq);

		meta_queue_blocked = true;
		return WQ_QUEUE_BLOCKED;
	}
	meta_queue_blocked = false;

	for (i = 0; i < MQ_SIZE; i++)
		if (process_subq(mq->subq[i], i)) {
			meta_queue_item_gone(mq);
			break;
		}
	return mq->size ? WQ_REQUEUE : WQ_SUCCESS;
}


/*
 * Look into the RN and queue it into the highest priority queue
 * at this point in time for processing.
 *
 * We will enqueue a route node only once per invocation.
 *
 * There are two possibilities here that should be kept in mind.
 * If the original invocation has not been pulled off for processing
 * yet, A subsuquent invocation can have a route entry with a better
 * meta queue index value and we can have a situation where
 * we might have the same node enqueued 2 times.  Not necessarily
 * an optimal situation but it should be ok.
 *
 * The other possibility is that the original invocation has not
 * been pulled off for processing yet, A subsusquent invocation
 * doesn't have a route_entry with a better meta-queue and the
 * original metaqueue index value will win and we'll end up with
 * the route node enqueued once.
 */
static int rib_meta_queue_add(struct meta_queue *mq, void *data)
{
	struct route_node *rn = NULL;
	struct route_entry *re = NULL, *curr_re = NULL;
	uint8_t qindex = MQ_SIZE, curr_qindex = MQ_SIZE;
	uint64_t curr, high;

	rn = (struct route_node *)data;

	RNODE_FOREACH_RE (rn, curr_re) {
		curr_qindex = route_info[curr_re->type].meta_q_map;

		if (curr_qindex <= qindex) {
			re = curr_re;
			qindex = curr_qindex;
		}
	}

	if (!re)
		return -1;

	/* Invariant: at this point we always have rn->info set. */
	/* A route node must only be in one sub-queue at a time. */
	if (CHECK_FLAG(rib_dest_from_rnode(rn)->flags, MQ_BIT_MASK)) {
		if (IS_ZEBRA_DEBUG_RIB_DETAILED) {
			/*
			 * curr_qindex_bitmask is power of 2, because a route node must only be in one sub-queue at a time,
			 * so for getting current sub-queue index from bitmask we may use part of classic msb function
			 * (find most significant set bit).
			 */
			const uint32_t curr_qindex_bitmask = CHECK_FLAG(rib_dest_from_rnode(rn)->flags, MQ_BIT_MASK);
			static const uint8_t pos[32] = { 0, 1, 28, 2, 29, 14, 24, 3,
				30, 22, 20, 15, 25, 17, 4, 8, 31, 27, 13, 23, 21, 19,
				16, 7, 26, 12, 18, 6, 11, 5, 10, 9 };

			curr_qindex = pos[(uint32_t)(curr_qindex_bitmask * 0x077CB531UL) >> 27];

			rnode_debug(rn, re->vrf_id,
				    "rn %p is already queued in sub-queue %s",
				    (void *)rn, subqueue2str(curr_qindex));
		}

		return -1;
	}

	SET_FLAG(rib_dest_from_rnode(rn)->flags, RIB_ROUTE_QUEUED(qindex));
	listnode_add(mq->subq[qindex], rn);
	route_lock_node(rn);
	mq->size++;
	atomic_fetch_add_explicit(&mq->total_metaq, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&mq->total_subq[qindex], 1, memory_order_relaxed);
	curr = listcount(mq->subq[qindex]);
	high = atomic_load_explicit(&mq->max_subq[qindex], memory_order_relaxed);
	if (curr > high)
		atomic_store_explicit(&mq->max_subq[qindex], curr, memory_order_relaxed);
	high = atomic_load_explicit(&mq->max_metaq, memory_order_relaxed);
	if (mq->size > high)
		atomic_store_explicit(&mq->max_metaq, mq->size, memory_order_relaxed);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		rnode_debug(rn, re->vrf_id, "queued rn %p into sub-queue %s mq size %u", (void *)rn,
			    subqueue2str(qindex), zrouter.mq->size);

	return 0;
}

static int early_label_meta_queue_add(struct meta_queue *mq, void *data)
{
	uint64_t curr, high;

	listnode_add(mq->subq[META_QUEUE_EARLY_LABEL], data);
	mq->size++;
	atomic_fetch_add_explicit(&mq->total_metaq, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&mq->total_subq[META_QUEUE_EARLY_LABEL], 1, memory_order_relaxed);
	curr = listcount(mq->subq[META_QUEUE_EARLY_LABEL]);
	high = atomic_load_explicit(&mq->max_subq[META_QUEUE_EARLY_LABEL], memory_order_relaxed);
	if (curr > high)
		atomic_store_explicit(&mq->max_subq[META_QUEUE_EARLY_LABEL], curr,
				      memory_order_relaxed);
	high = atomic_load_explicit(&mq->max_metaq, memory_order_relaxed);
	if (mq->size > high)
		atomic_store_explicit(&mq->max_metaq, mq->size, memory_order_relaxed);

	return 0;
}

static int rib_meta_queue_nhg_ctx_add(struct meta_queue *mq, void *data)
{
	struct nhg_ctx *ctx = NULL;
	uint8_t qindex = META_QUEUE_NHG;
	struct wq_nhg_wrapper *w;
	uint64_t curr, high;

	ctx = (struct nhg_ctx *)data;

	if (!ctx)
		return -1;

	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_nhg_wrapper));

	w->type = WQ_NHG_WRAPPER_TYPE_CTX;
	w->u.ctx = ctx;

	listnode_add(mq->subq[qindex], w);
	mq->size++;
	atomic_fetch_add_explicit(&mq->total_metaq, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&mq->total_subq[qindex], 1, memory_order_relaxed);
	curr = listcount(mq->subq[qindex]);
	high = atomic_load_explicit(&mq->max_subq[qindex], memory_order_relaxed);
	if (curr > high)
		atomic_store_explicit(&mq->max_subq[qindex], curr, memory_order_relaxed);
	high = atomic_load_explicit(&mq->max_metaq, memory_order_relaxed);
	if (mq->size > high)
		atomic_store_explicit(&mq->max_metaq, mq->size, memory_order_relaxed);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("NHG Context id=%u queued into sub-queue %s mq size %u", ctx->id,
			   subqueue2str(qindex), zrouter.mq->size);

	return 0;
}

static int rib_meta_queue_nhg_process(struct meta_queue *mq, void *data,
				      bool deletion)
{
	struct nhg_hash_entry *nhe = NULL;
	uint8_t qindex = META_QUEUE_NHG;
	struct wq_nhg_wrapper *w, *ow;
	struct listnode *node, *nnode;
	uint64_t curr, high;

	nhe = (struct nhg_hash_entry *)data;

	if (!nhe)
		return -1;

	/*
	 * A word about a group takes the place of the one that waits, but for a
	 * delete behind an add: a route that waits may name what was added.
	 */
	for (ALL_LIST_ELEMENTS(mq->subq[qindex], node, nnode, ow)) {
		if (ow->type == WQ_NHG_WRAPPER_TYPE_NHG && ow->u.nhe->id == nhe->id &&
		    (!deletion || ow->deletion)) {
			list_delete_node(mq->subq[qindex], node);
			meta_queue_item_gone(mq);
			atomic_fetch_sub_explicit(&mq->total_metaq, 1, memory_order_relaxed);
			atomic_fetch_sub_explicit(&mq->total_subq[qindex], 1, memory_order_relaxed);
			zebra_nhg_free(ow->u.nhe);
			XFREE(MTYPE_WQ_WRAPPER, ow);
		}
	}

	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_nhg_wrapper));

	w->type = WQ_NHG_WRAPPER_TYPE_NHG;
	w->u.nhe = nhe;
	w->deletion = deletion;

	listnode_add(mq->subq[qindex], w);
	mq->size++;
	atomic_fetch_add_explicit(&mq->total_metaq, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&mq->total_subq[qindex], 1, memory_order_relaxed);
	curr = listcount(mq->subq[qindex]);
	high = atomic_load_explicit(&mq->max_subq[qindex], memory_order_relaxed);
	if (curr > high)
		atomic_store_explicit(&mq->max_subq[qindex], curr, memory_order_relaxed);
	high = atomic_load_explicit(&mq->max_metaq, memory_order_relaxed);
	if (mq->size > high)
		atomic_store_explicit(&mq->max_metaq, mq->size, memory_order_relaxed);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("NHG id=%u queued into sub-queue %s mq size %u", nhe->id,
			   subqueue2str(qindex), zrouter.mq->size);

	return 0;
}

static int rib_meta_queue_nhg_add(struct meta_queue *mq, void *data)
{
	return rib_meta_queue_nhg_process(mq, data, false);
}

static int rib_meta_queue_nhg_del(struct meta_queue *mq, void *data)
{
	return rib_meta_queue_nhg_process(mq, data, true);
}

static int rib_meta_queue_evpn_add(struct meta_queue *mq, void *data)
{
	struct wq_evpn_wrapper *w = data;
	uint64_t curr, high;

	w->selection = zebra_evpn_selection_number();
	listnode_add(mq->subq[META_QUEUE_EVPN], data);
	mq->size++;
	atomic_fetch_add_explicit(&mq->total_metaq, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&mq->total_subq[META_QUEUE_EVPN], 1, memory_order_relaxed);
	curr = listcount(mq->subq[META_QUEUE_EVPN]);
	high = atomic_load_explicit(&mq->max_subq[META_QUEUE_EVPN], memory_order_relaxed);
	if (curr > high)
		atomic_store_explicit(&mq->max_subq[META_QUEUE_EVPN], curr, memory_order_relaxed);
	high = atomic_load_explicit(&mq->max_metaq, memory_order_relaxed);
	if (mq->size > high)
		atomic_store_explicit(&mq->max_metaq, mq->size, memory_order_relaxed);

	return 0;
}

static int mq_add_handler(void *data,
			  int (*mq_add_func)(struct meta_queue *mq, void *data))
{
	if (zrouter.ribq == NULL) {
		flog_err(EC_ZEBRA_WQ_NONEXISTENT,
			 "%s: work_queue does not exist!", __func__);
		return -1;
	}

#ifdef DEV_BUILD
	assertf(zapi_handler_may_queue(),
		"a message's handler queues something, zserv_handlers[] does not say so");
#endif

	/*
	 * The RIB queue should normally be either empty or holding the only
	 * work_queue_item element. In the latter case this element would
	 * hold a pointer to the meta queue structure, which must be used to
	 * actually queue the route nodes to process. So create the MQ
	 * holder, if necessary, then push the work into it in any case.
	 * This semantics was introduced after 0.99.9 release.
	 */
	if (work_queue_empty(zrouter.ribq))
		work_queue_add(zrouter.ribq, zrouter.mq);

	return mq_add_func(zrouter.mq, data);
}

uint32_t zebra_rib_meta_queue_size(void)
{
	return zrouter.mq->size;
}

void mpls_ftn_uninstall(struct zebra_vrf *zvrf, enum lsp_types_t type, struct prefix *prefix,
			uint8_t route_type, uint16_t route_instance)
{
	struct wq_label_wrapper *w;

	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_label_wrapper));

	w->type = WQ_LABEL_FTN_UNINSTALL;
	w->vrf_id = zvrf->vrf->vrf_id;
	w->p = *prefix;
	w->ltype = type;
	w->route_type = route_type;
	w->route_instance = route_instance;

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("Early Label Handling for (%s:%u:%u)%pFX", zvrf_name(zvrf),
			   zvrf_id(zvrf), zvrf->table_id, prefix);

	mq_add_handler(w, early_label_meta_queue_add);
}

void mpls_zapi_labels_process(bool add_p, bool replace_p, struct zebra_vrf *zvrf,
			      const struct zapi_labels *zl, const struct zebra_sayer *by)
{
	struct wq_label_wrapper *w;

	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_label_wrapper));
	w->type = WQ_LABEL_LABELS_PROCESS;
	w->vrf_id = zvrf->vrf->vrf_id;
	w->by = *by;
	w->add_p = add_p;
	w->replace_p = replace_p;
	w->zl = *zl;

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("Early Label Handling: Labels Process");

	mq_add_handler(w, early_label_meta_queue_add);
}

/*
 * A session ends, and its entries with it. An add applied after that would
 * make one nobody ends, or put a label of the life before on a route the next
 * session said. A delete is done: it names what the session itself said.
 */
void mpls_zapi_labels_end(const struct zebra_client_end *end)
{
	struct list *l = zrouter.mq ? zrouter.mq->subq[META_QUEUE_EARLY_LABEL] : NULL;
	struct listnode *node, *nnode;
	struct wq_label_wrapper *w;

	if (!l)
		return;
	for (ALL_LIST_ELEMENTS(l, node, nnode, w)) {
		if (!w->add_p || !zebra_client_end_takes(end, &w->by))
			continue;
		XFREE(MTYPE_WQ_WRAPPER, w);
		list_delete_node(l, node);
		meta_queue_item_gone(zrouter.mq);
	}
}

/* Add route_node to work queue and schedule processing */
int rib_queue_add(struct route_node *rn)
{
	assert(rn);

	/* Pointless to queue a route_node with no RIB entries to add or remove
	 */
	if (!rnode_to_ribs(rn)) {
		zlog_debug("%s: called for route_node (%p, %u) with no ribs",
			   __func__, (void *)rn, route_node_get_lock_count(rn));
		zlog_backtrace(LOG_DEBUG);
		return -1;
	}

	return mq_add_handler(rn, rib_meta_queue_add);
}

/*
 * Enqueue incoming nhg info from OS for processing
 */
int rib_queue_nhg_ctx_add(struct nhg_ctx *ctx)
{
	assert(ctx);

	return mq_add_handler(ctx, rib_meta_queue_nhg_ctx_add);
}

/*
 * Enqueue incoming nhg from proto daemon for processing
 */
int rib_queue_nhe_add(struct nhg_hash_entry *nhe)
{
	if (nhe == NULL)
		return -1;

	return mq_add_handler(nhe, rib_meta_queue_nhg_add);
}

/*
 * Enqueue incoming nhg from proto daemon for processing
 */
int rib_queue_nhe_del(struct nhg_hash_entry *nhe)
{
	if (nhe == NULL)
		return -1;

	return mq_add_handler(nhe, rib_meta_queue_nhg_del);
}

void rib_queued_nhgs(void (*cb)(uint32_t id, void *arg), void *arg)
{
	const struct wq_nhg_wrapper *w;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(zrouter.mq->subq[META_QUEUE_NHG], node, w))
		if (w->type == WQ_NHG_WRAPPER_TYPE_NHG && !w->deletion)
			cb(w->u.nhe->id, arg);
}

/*
 * Enqueue evpn route for processing
 */
int zebra_rib_queue_evpn_route_add(vni_t l3vni, uint64_t incarnation, const struct ethaddr *rmac,
				   const struct ipaddr *vtep_ip, const struct prefix *host_prefix,
				   const struct zserv *client)
{
	struct wq_evpn_wrapper *w;

	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_evpn_wrapper));

	w->type = WQ_EVPN_WRAPPER_TYPE_VRFROUTE;
	w->add_p = true;
	w->vni = l3vni;
	w->tenancy = zebra_vxlan_l3vni_tenancy(l3vni, incarnation);
	w->macaddr = *rmac;
	w->ip = *vtep_ip;
	w->prefix = *host_prefix;
	w->session = zserv_client_number(client);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("%s: %pIA, L3VNI %u %pFX enqueued", __func__, vtep_ip, l3vni,
			   host_prefix);

	return mq_add_handler(w, rib_meta_queue_evpn_add);
}

int zebra_rib_queue_evpn_route_del(vni_t l3vni, uint64_t incarnation, const struct ipaddr *vtep_ip,
				   const struct prefix *host_prefix, const struct zserv *client)
{
	struct wq_evpn_wrapper *w;

	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_evpn_wrapper));

	w->type = WQ_EVPN_WRAPPER_TYPE_VRFROUTE;
	w->add_p = false;
	w->vni = l3vni;
	w->tenancy = zebra_vxlan_l3vni_tenancy(l3vni, incarnation);
	w->ip = *vtep_ip;
	w->prefix = *host_prefix;
	w->session = zserv_client_number(client);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("%s: %pIA, L3VNI %u %pFX enqueued", __func__, vtep_ip, l3vni,
			   host_prefix);

	return mq_add_handler(w, rib_meta_queue_evpn_add);
}

bool rib_evpn_way_moved(struct route_node *rn, struct route_entry *re)
{
	const struct nexthop *nh = re->nhe ? re->nhe->nhg.nexthop : NULL;

	while (nh && !CHECK_FLAG(nh->flags, NEXTHOP_FLAG_EVPN_NAMED))
		nh = nh->next;
	if (!nh && !(re->nhe && PROTO_OWNED(re->nhe)))
		return false;
	SET_FLAG(re->status, ROUTE_ENTRY_CHANGED);
	rib_queue_add(rn);
	return true;
}

void zebra_rib_queue_evpn_look(vrf_id_t tenant, unsigned int work)
{
	struct evpn_look *look, key = { .tenant = tenant };
	struct wq_evpn_wrapper *w;

	/* no queue: zebra ends */
	if (!zrouter.ribq || zebra_router_in_shutdown())
		return;

	look = evpn_looks_find(&evpn_looks_wait, &key);
	if (!look) {
		look = XCALLOC(MTYPE_EVPN_LOOK, sizeof(*look));
		look->tenant = tenant;
		evpn_looks_add(&evpn_looks_wait, look);
	}
	if (!evpn_way_ask(&look->work, work))
		return;

	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_evpn_wrapper));
	w->type = WQ_EVPN_WRAPPER_TYPE_LOOK;
	w->vrf_id = tenant;

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("%s: VRF %u, work 0x%x enqueued", __func__, tenant, work);

	mq_add_handler(w, rib_meta_queue_evpn_add);
}

void zebra_rib_queue_nht_look(void)
{
	struct wq_evpn_wrapper *w;

	if (nht_look_waits || !zrouter.ribq || zebra_router_in_shutdown())
		return;
	nht_look_waits = true;
	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_evpn_wrapper));
	w->type = WQ_EVPN_WRAPPER_TYPE_NHT;
	w->vrf_id = VRF_UNKNOWN;
	mq_add_handler(w, rib_meta_queue_evpn_add);
}

/*
 * Each EVPN next hop of the entry re of rn is looked at once the queue gets
 * to it (rib_evpn_next_hop_settle()), as one that a route of vrf_id holds.
 */
static void rib_evpn_next_hops_look(const struct route_node *rn, const struct route_entry *re,
				    vrf_id_t vrf_id)
{
	const struct prefix *p, *src_p;
	struct wq_evpn_wrapper *w;
	const struct nexthop *nh;
	struct ipaddr vtep_ip;
	vrf_id_t tenant;

	/* no queue: zebra ends */
	if (!re->nhe || !zrouter.ribq)
		return;

	srcdest_rnode_prefixes(rn, &p, &src_p);
	for (ALL_NEXTHOPS(re->nhe->nhg, nh)) {
		if (!nexthop_evpn_named(nh, &tenant, &vtep_ip))
			continue;

		w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_evpn_wrapper));
		w->type = WQ_EVPN_WRAPPER_TYPE_NEXT_HOP;
		w->vrf_id = tenant;
		w->ip = vtep_ip;
		w->prefix = *p;
		w->rib_vrf_id = vrf_id;
		w->rib_table_id = re->table;

		if (IS_ZEBRA_DEBUG_RIB_DETAILED)
			zlog_debug("%s: %pIA in VRF %u, %pFX of VRF %u table %u enqueued",
				   __func__, &vtep_ip, tenant, p, vrf_id, re->table);

		mq_add_handler(w, rib_meta_queue_evpn_add);
	}
}

/* The entry re joined rn, left it, or is there again */
static void rib_evpn_next_hops_changed(const struct route_node *rn, const struct route_entry *re)
{
	rib_evpn_next_hops_look(rn, re, re->vrf_id);
}

void rib_evpn_next_hops_moved(const struct route_node *rn, const struct route_entry *re,
			      vrf_id_t old_vrf_id)
{
	/* first the hold it has now, so that a next hop does not leave between the two */
	rib_evpn_next_hops_look(rn, re, re->vrf_id);
	rib_evpn_next_hops_look(rn, re, old_vrf_id);
}

/* Enqueue EVPN remote ES for processing */
int zebra_rib_queue_evpn_rem_es_add(const esi_t *esi, const struct ipaddr *vtep_ip, uint32_t flags,
				    const struct zserv *client)
{
	struct wq_evpn_wrapper *w;
	char buf[ESI_STR_LEN];

	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_evpn_wrapper));

	w->type = WQ_EVPN_WRAPPER_TYPE_REM_ES;
	w->add_p = true;
	w->esi = *esi;
	w->ip = *vtep_ip;
	w->flags = flags;
	w->session = zserv_client_number(client);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("%s: vtep %pIA, esi %s enqueued", __func__, vtep_ip,
			   esi_to_str(esi, buf, sizeof(buf)));

	return mq_add_handler(w, rib_meta_queue_evpn_add);
}

int zebra_rib_queue_evpn_rem_es_del(const esi_t *esi, const struct ipaddr *vtep_ip,
				    const struct zserv *client)
{
	struct wq_evpn_wrapper *w;
	char buf[ESI_STR_LEN];

	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_evpn_wrapper));

	w->type = WQ_EVPN_WRAPPER_TYPE_REM_ES;
	w->add_p = false;
	w->esi = *esi;
	w->ip = *vtep_ip;
	w->session = zserv_client_number(client);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED) {
		if (memcmp(esi, zero_esi, sizeof(esi_t)) != 0)
			esi_to_str(esi, buf, sizeof(buf));
		else
			strlcpy(buf, "-", sizeof(buf));

		zlog_debug("%s: vtep %pIA, esi %s enqueued", __func__, vtep_ip, buf);
	}

	return mq_add_handler(w, rib_meta_queue_evpn_add);
}

/*
 * Enqueue EVPN remote macip update for processing
 */
int zebra_rib_queue_evpn_rem_macip_add(vni_t vni, uint64_t incarnation,
				       const struct ethaddr *macaddr, const struct ipaddr *ipaddr,
				       uint8_t flags, uint8_t arp_nd, uint32_t seq,
				       struct ipaddr *vtep_ip, const esi_t *esi,
				       const struct ipaddr *peer_vtep, const struct zserv *client)
{
	struct wq_evpn_wrapper *w;
	char buf[ESI_STR_LEN];

	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_evpn_wrapper));

	w->type = WQ_EVPN_WRAPPER_TYPE_REM_MACIP;
	w->add_p = true;
	w->vni = vni;
	w->incarnation = incarnation;
	w->publication = zebra_evpn_publication(vni, incarnation);
	w->macaddr = *macaddr;
	w->ip = *ipaddr;
	w->flags = flags;
	w->arp_nd = arp_nd;
	w->seq = seq;
	w->vtep_ip = *vtep_ip;
	w->esi = *esi;
	w->peer_vtep = *peer_vtep;
	w->session = zserv_client_number(client);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED) {
		if (memcmp(esi, zero_esi, sizeof(esi_t)) != 0)
			esi_to_str(esi, buf, sizeof(buf));
		else
			strlcpy(buf, "-", sizeof(buf));

		zlog_debug("%s: mac %pEA, vtep %pIA, esi %s enqueued", __func__, macaddr, vtep_ip,
			   buf);
	}

	return mq_add_handler(w, rib_meta_queue_evpn_add);
}

int zebra_rib_queue_evpn_rem_macip_del(vni_t vni, uint64_t incarnation,
				       const struct ethaddr *macaddr, const struct ipaddr *ip,
				       struct ipaddr *vtep_ip, const struct zserv *client)
{
	struct wq_evpn_wrapper *w;

	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_evpn_wrapper));

	w->type = WQ_EVPN_WRAPPER_TYPE_REM_MACIP;
	w->add_p = false;
	w->vni = vni;
	w->incarnation = incarnation;
	w->macaddr = *macaddr;
	w->ip = *ip;
	w->vtep_ip = *vtep_ip;
	w->session = zserv_client_number(client);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("%s: mac %pEA, vtep %pIA enqueued", __func__, macaddr, vtep_ip);

	return mq_add_handler(w, rib_meta_queue_evpn_add);
}

/*
 * Enqueue remote VTEP address for processing
 */
int zebra_rib_queue_evpn_rem_vtep_add(vrf_id_t vrf_id, vni_t vni, uint64_t incarnation,
				      struct ipaddr *vtep_ip, int flood_control,
				      const struct zserv *client)
{
	struct wq_evpn_wrapper *w;

	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_evpn_wrapper));

	w->type = WQ_EVPN_WRAPPER_TYPE_REM_VTEP;
	w->add_p = true;
	w->vrf_id = vrf_id;
	w->vni = vni;
	w->incarnation = incarnation;
	w->publication = zebra_evpn_publication(vni, incarnation);
	w->vtep_ip = *vtep_ip;
	w->flags = flood_control;
	w->session = zserv_client_number(client);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("%s: vrf %u, vtep %pIA enqueued", __func__, vrf_id, vtep_ip);

	return mq_add_handler(w, rib_meta_queue_evpn_add);
}

int zebra_rib_queue_evpn_rem_vtep_del(vrf_id_t vrf_id, vni_t vni, uint64_t incarnation,
				      struct ipaddr *vtep_ip, const struct zserv *client)
{
	struct wq_evpn_wrapper *w;

	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_evpn_wrapper));

	w->type = WQ_EVPN_WRAPPER_TYPE_REM_VTEP;
	w->add_p = false;
	w->vrf_id = vrf_id;
	w->vni = vni;
	w->incarnation = incarnation;
	w->vtep_ip = *vtep_ip;
	w->session = zserv_client_number(client);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("%s: vrf %u, vtep %pIA enqueued", __func__, vrf_id, vtep_ip);

	return mq_add_handler(w, rib_meta_queue_evpn_add);
}

bool zebra_rib_queue_evpn_empty(void)
{
	return !zrouter.mq || !listcount(zrouter.mq->subq[META_QUEUE_EVPN]);
}

int zebra_rib_queue_evpn_remote_end(vni_t vni, uint64_t incarnation, const struct zserv *client)
{
	struct wq_evpn_wrapper *w;

	w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(struct wq_evpn_wrapper));

	w->type = WQ_EVPN_WRAPPER_TYPE_REMOTE_END;
	/* a delete: the close of the session does not drop it */
	w->add_p = false;
	w->vni = vni;
	w->incarnation = incarnation;
	w->session = zserv_client_number(client);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("%s: VNI %u enqueued", __func__, vni);

	return mq_add_handler(w, rib_meta_queue_evpn_add);
}

int zebra_rib_queue_evpn_es_word(vni_t vni, uint64_t incarnation, const esi_t *esi,
				 struct evpn_es_word *word, const struct zserv *client)
{
	struct wq_evpn_wrapper *w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(*w));
	char buf[ESI_STR_LEN];

	w->type = WQ_EVPN_WRAPPER_TYPE_ES_WORD;
	w->add_p = word;
	w->vni = vni;
	w->incarnation = incarnation;
	w->esi = *esi;
	w->session = zserv_client_number(client);
	if (word) {
		w->publication = zebra_evpn_publication(vni, incarnation);
		w->word = *word;
		*word = (struct evpn_es_word){};
	}

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("%s: VNI %u, %s of esi %s enqueued", __func__, vni,
			   word ? "word" : "end of the word", esi_to_str(esi, buf, sizeof(buf)));

	return mq_add_handler(w, rib_meta_queue_evpn_add);
}

int zebra_rib_queue_evpn_es_role(vni_t vni, uint64_t incarnation, const esi_t *esi,
				 uint64_t number, enum evpn_df_word word, uint32_t count,
				 const struct zserv *client)
{
	struct wq_evpn_wrapper *w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(*w));

	w->type = WQ_EVPN_WRAPPER_TYPE_ES_ROLE;
	w->add_p = word != EVPN_DF_WORD_NONE;
	w->vni = vni;
	w->incarnation = incarnation;
	if (w->add_p)
		w->publication = zebra_evpn_publication(vni, incarnation);
	w->esi = *esi;
	w->df_number = number;
	w->df_word = word;
	w->df_count = count;
	w->session = zserv_client_number(client);
	evpn_df_waits(w->session);

	return mq_add_handler(w, rib_meta_queue_evpn_add);
}

int zebra_rib_queue_evpn_es_port(const esi_t *esi, const struct zapi_evpn_es_port *port,
				 const struct zserv *client)
{
	struct wq_evpn_wrapper *w = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(*w));

	w->type = WQ_EVPN_WRAPPER_TYPE_ES_PORT;
	w->add_p = true;
	w->esi = *esi;
	w->es_port = *port;
	w->session = zserv_client_number(client);
	evpn_df_waits(w->session);

	return mq_add_handler(w, rib_meta_queue_evpn_add);
}

bool rib_evpn_df_other_waits(const esi_t *esi, uint32_t session)
{
	const struct list *l = zrouter.mq ? zrouter.mq->subq[META_QUEUE_EVPN] : NULL;
	const struct wq_evpn_wrapper *w;
	const struct listnode *node;

	if (!l)
		return false;
	for (ALL_LIST_ELEMENTS_RO(l, node, w)) {
		if (w->session != session || memcmp(&w->esi, esi, sizeof(*esi)))
			continue;
		if (w->type == WQ_EVPN_WRAPPER_TYPE_REM_ES && w->add_p)
			return true;
		if (w->type == WQ_EVPN_WRAPPER_TYPE_ES_ROLE && w->df_word != EVPN_DF_WORD_ALONE)
			return true;
	}
	return false;
}

void zebra_rib_queue_evpn_client_gone(const struct zserv *client)
{
	struct list *l = zrouter.mq ? zrouter.mq->subq[META_QUEUE_EVPN] : NULL;
	struct listnode *node, *nnode;
	struct wq_evpn_wrapper *w;
	unsigned int n = 0;

	if (!l || !client)
		return;
	for (ALL_LIST_ELEMENTS(l, node, nnode, w)) {
		/*
		 * An add applied after the close would outlive the session.
		 * A delete is a withdrawal the session made: it is done, in
		 * front of what the next session says.
		 */
		if (w->session != zserv_client_number(client) || !w->add_p)
			continue;
		wq_evpn_free(w);
		list_delete_node(l, node);
		meta_queue_item_gone(zrouter.mq);
		n++;
	}
	if (n && IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("%s: %u remote EVPN adds of %s dropped, its session ended", __func__, n,
			   zebra_route_string(client->proto));
}

/* Create new meta queue.
   A destructor function doesn't seem to be necessary here.
 */
static struct meta_queue *meta_queue_new(void)
{
	struct meta_queue *new;
	unsigned i;

	new = XCALLOC(MTYPE_WORK_QUEUE, sizeof(struct meta_queue));

	for (i = 0; i < MQ_SIZE; i++)
		new->subq[i] = list_new();

	return new;
}

/*
 * Whether an item of the VRF vrf_id goes now: with its own VRF, and with zvrf
 * NULL. When zebra ends every VRF does, so the first one takes the items of all:
 * the queue is walked once and not once for each VRF.
 */
static bool meta_queue_vrf_ends(const struct zebra_vrf *zvrf, vrf_id_t vrf_id)
{
	return !zvrf || zebra_router_in_shutdown() || zvrf->vrf->vrf_id == vrf_id;
}

/*
 * Clean up the EVPN meta-queue list. With a VRF the RIB's own looks at its
 * next hops go, but for the one at the routes that name it: they are in other
 * tables too. A word of bgpd names an instance or a segment and no VRF: it
 * waits for its turn, where the instance decides, or a delete would be lost.
 * When zebra ends no instance is left to decide, they have ended in front of
 * the VRFs (zebra_evpn_stop()).
 */
static void evpn_meta_queue_free(struct meta_queue *mq, struct list *l,
				 struct zebra_vrf *zvrf)
{
	const bool all = !zvrf || zebra_router_in_shutdown();
	struct listnode *node, *nnode;
	struct wq_evpn_wrapper *w;

	/* Free the node wrapper object, and the struct it wraps */
	for (ALL_LIST_ELEMENTS(l, node, nnode, w)) {
		if (!all && (wq_evpn_is_bgpds(w) || w->type == WQ_EVPN_WRAPPER_TYPE_LOOK ||
			     w->type == WQ_EVPN_WRAPPER_TYPE_NHT || w->vrf_id != zvrf->vrf->vrf_id))
			continue;

		node->data = NULL;

		wq_evpn_free(w);

		list_delete_node(l, node);
		meta_queue_item_gone(mq);
	}
	if (all) {
		nht_look_waits = false;
		evpn_looks_free(&evpn_looks_wait);
		event_cancel(&t_evpn_df_words_over);
	}
}

/* Clean up the nhg meta-queue list */
static void nhg_meta_queue_free(struct meta_queue *mq, struct list *l,
				struct zebra_vrf *zvrf)
{
	struct wq_nhg_wrapper *w;
	struct listnode *node, *nnode;

	/* Free the node wrapper object, and the struct it wraps */
	for (ALL_LIST_ELEMENTS(l, node, nnode, w)) {
		if (w->type == WQ_NHG_WRAPPER_TYPE_CTX &&
		    !meta_queue_vrf_ends(zvrf, w->u.ctx->vrf_id))
			continue;
		if (w->type == WQ_NHG_WRAPPER_TYPE_NHG &&
		    !meta_queue_vrf_ends(zvrf, w->u.nhe->vrf_id))
			continue;
		if (w->type == WQ_NHG_WRAPPER_TYPE_CTX)
			nhg_ctx_free(&w->u.ctx);
		else if (w->type == WQ_NHG_WRAPPER_TYPE_NHG)
			zebra_nhg_free(w->u.nhe);

		node->data = NULL;
		XFREE(MTYPE_WQ_WRAPPER, w);

		list_delete_node(l, node);
		meta_queue_item_gone(mq);
	}
}

static void early_label_meta_queue_free(struct meta_queue *mq, struct list *l,
					struct zebra_vrf *zvrf)
{
	struct wq_label_wrapper *w;
	struct listnode *node, *nnode;

	for (ALL_LIST_ELEMENTS(l, node, nnode, w)) {
		if (!meta_queue_vrf_ends(zvrf, w->vrf_id))
			continue;

		switch (w->type) {
		case WQ_LABEL_FTN_UNINSTALL:
		case WQ_LABEL_LABELS_PROCESS:
			break;
		}

		node->data = NULL;
		XFREE(MTYPE_WQ_WRAPPER, w);
		list_delete_node(l, node);
		meta_queue_item_gone(mq);
	}
}

static void rib_meta_queue_free(struct meta_queue *mq, struct list *l,
				struct zebra_vrf *zvrf)
{
	struct route_node *rnode;
	struct listnode *node, *nnode;

	for (ALL_LIST_ELEMENTS(l, node, nnode, rnode)) {
		rib_dest_t *dest = rib_dest_from_rnode(rnode);

		if (dest && rib_dest_vrf(dest) != zvrf && !zebra_router_in_shutdown())
			continue;

		/*
		 * Clear the per-dest queued bit before unlinking the node from
		 * the sub-queue.  For a non-default VRF the dest survives the
		 * disable (the table is retained, see zebra_vrf_disable()), so
		 * if we leave RIB_ROUTE_QUEUED set here, every subsequent
		 * rib_meta_queue_add() for this route node is rejected as
		 * "already queued" and the node is never processed again -
		 * leaving its routes stuck ROUTE_ENTRY_CHANGED/inactive until
		 * the daemon is restarted.  process_subq_route() clears this on
		 * the normal dequeue path; the flush path must do the same.
		 */
		if (dest)
			UNSET_FLAG(dest->flags, MQ_BIT_MASK);

		route_unlock_node(rnode);
		node->data = NULL;
		list_delete_node(l, node);
		meta_queue_item_gone(mq);
	}
}

static void early_route_meta_queue_free(struct meta_queue *mq, struct list *l,
					const struct zebra_vrf *zvrf)
{
	struct zebra_early_route *ere;
	struct listnode *node, *nnode;

	for (ALL_LIST_ELEMENTS(l, node, nnode, ere)) {
		if (!meta_queue_vrf_ends(zvrf, ere->re->vrf_id))
			continue;

		early_route_memory_free(ere);
		node->data = NULL;
		list_delete_node(l, node);
		meta_queue_item_gone(mq);
	}
}

static void rib_meta_queue_gr_run_free(struct meta_queue *mq, struct list *l,
				       struct zebra_vrf *zvrf)
{
	struct meta_q_gr_run *gr_run;
	struct listnode *node, *nnode;

	for (ALL_LIST_ELEMENTS(l, node, nnode, gr_run)) {
		/*
		 * what is left of a client goes also when the VRF is gone by then: with
		 * the end of a stale time, or of a restart in all families
		 */
		if (zvrf && (gr_run->stale_over || gr_run->afi == AFI_UNSPEC || gr_run->groups))
			continue;
		if (!meta_queue_vrf_ends(zvrf, gr_run->vrf_id))
			continue;
		if (gr_run->groups)
			zebra_nhg_settle_forget();

		XFREE(MTYPE_WQ_WRAPPER, gr_run);
		node->data = NULL;
		list_delete_node(l, node);
		meta_queue_item_gone(mq);
	}
}

static void rib_meta_queue_finished_startup_free(struct meta_queue *mq, struct list *l)
{
	struct listnode *node, *nnode;
	void *data;


	for (ALL_LIST_ELEMENTS(l, node, nnode, data)) {
		XFREE(MTYPE_WQ_WRAPPER, data);
		node->data = NULL;
		list_delete_node(l, node);
		meta_queue_item_gone(mq);
	}
}

/*
 * The items of a VRF that ends go, with NULL the whole queue. An item that is
 * no VRF's stays: zebra or a client waits for it whichever VRF ends. When
 * zebra ends the first VRF takes the items of all, see meta_queue_vrf_ends().
 */
void meta_queue_free(struct meta_queue *mq, struct zebra_vrf *zvrf)
{
	enum meta_queue_indexes i;

	for (i = 0; i < MQ_SIZE; i++) {
		/* Some subqueues may need cleanup - nhgs for example */
		switch (i) {
		case META_QUEUE_NHG:
			nhg_meta_queue_free(mq, mq->subq[i], zvrf);
			break;
		case META_QUEUE_EVPN:
			evpn_meta_queue_free(mq, mq->subq[i], zvrf);
			break;
		case META_QUEUE_EARLY_ROUTE:
			early_route_meta_queue_free(mq, mq->subq[i], zvrf);
			break;
		case META_QUEUE_EARLY_LABEL:
			early_label_meta_queue_free(mq, mq->subq[i], zvrf);
			break;
		case META_QUEUE_CONNECTED:
		case META_QUEUE_KERNEL:
		case META_QUEUE_STATIC:
		case META_QUEUE_NOTBGP:
		case META_QUEUE_BGP:
		case META_QUEUE_OTHER:
			rib_meta_queue_free(mq, mq->subq[i], zvrf);
			break;
		case META_QUEUE_GR_RUN:
			rib_meta_queue_gr_run_free(mq, mq->subq[i], zvrf);
			break;
		case META_QUEUE_FINISHED_STARTUP:
			if (!zvrf)
				rib_meta_queue_finished_startup_free(mq, mq->subq[i]);
			break;
		}
		if (!zvrf)
			list_delete(&mq->subq[i]);
	}

	if (!zvrf)
		XFREE(MTYPE_WORK_QUEUE, mq);
}

/* initialise zebra rib work queue */
static void rib_queue_init(void)
{
	assert(MQ_SIZE - 1 == META_QUEUE_FINISHED_STARTUP);

	zrouter.ribq = work_queue_new(zrouter.master, "route_node processing");

	/* fill in the work queue spec */
	zrouter.ribq->spec.workfunc = &meta_queue_process;
	zrouter.ribq->spec.completion_func = NULL;
	/* XXX: TODO: These should be runtime configurable via vty */
	zrouter.ribq->spec.max_retries = 3;
	zrouter.ribq->spec.hold = ZEBRA_RIB_PROCESS_HOLD_TIME;
	zrouter.ribq->spec.retry = ZEBRA_RIB_PROCESS_RETRY_TIME;

	zrouter.mq = meta_queue_new();

	return;
}

rib_dest_t *zebra_rib_create_dest(struct route_node *rn)
{
	rib_dest_t *dest;

	/* one that is there would stay on the list of its group */
	assert(!rn->info);
	dest = XCALLOC(MTYPE_RIB_DEST, sizeof(rib_dest_t));
	rnh_list_init(&dest->nht);
	re_list_init(&dest->routes);
	route_lock_node(rn); /* rn route table reference */
	rn->info = dest;
	dest->rnode = rn;

	return dest;
}

/* RIB updates are processed via a queue of pointers to route_nodes.
 *
 * The queue length is bounded by the maximal size of the routing table,
 * as a route_node will not be requeued, if already queued.
 *
 * REs are submitted via rib_addnode or rib_delnode which set minimal
 * state, or static_install_route (when an existing RE is updated)
 * and then submit route_node to queue for best-path selection later.
 * Order of add/delete state changes are preserved for any given RE.
 *
 * Deleted REs are reaped during best-path selection.
 *
 * rib_addnode
 * |-> rib_link or unset ROUTE_ENTRY_REMOVE      |->Update kernel with
 *       |-------->|                             |  best RE, if required
 *                 |                             |
 * static_install->|->rib_addqueue...... -> rib_process
 *                 |                             |
 *       |-------->|                             |-> rib_unlink
 *       |-> set ROUTE_ENTRY_REMOVE              |
 * rib_delnode                                  (RE freed)
 *
 * The 'info' pointer of a route_node points to a rib_dest_t
 * ('dest'). Queueing state for a route_node is kept on the dest. The
 * dest is created on-demand by rib_link() and is kept around at least
 * as long as there are ribs hanging off it (@see rib_gc_dest()).
 *
 * Refcounting (aka "locking" throughout the Zebra and FRR code):
 *
 * - route_nodes: refcounted by:
 *   - dest attached to route_node:
 *     - managed by: rib_link/rib_gc_dest
 *   - route_node processing queue
 *     - managed by: rib_addqueue, rib_process.
 *
 */

/*
 * The tables that have a route entry, in the order of zrouter.tables. What asks
 * something of every route walks these: most tables of many VRFs are empty.
 */
static int rib_routed_table_cmp(const struct rib_table_info *a, const struct rib_table_info *b)
{
	return numcmp(a->table_id, b->table_id) ?: numcmp(a->afi, b->afi)
	       ?: numcmp(a->safi, b->safi);
}

DECLARE_RBTREE_UNIQ(rib_routed_tables, struct rib_table_info, routed_item, rib_routed_table_cmp);
static struct rib_routed_tables_head routed_tables = INIT_RBTREE_UNIQ(routed_tables);

/*
 * What the entry holds in the L3 instance of a tenant that got it now: the
 * holds of before went with the tenant, and a route that came in front of the
 * instance found none. It does not matter if the route can be used.
 */
static void evpn_look_settle(const struct evpn_looks_head *looks, const struct route_node *rn,
			     const struct route_entry *re)
{
	const struct prefix *p, *src_p;
	const struct evpn_look *look;
	const struct nexthop *nh;
	struct ipaddr vtep_ip;
	vrf_id_t tenant;

	if (!re->nhe || CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
		return;
	srcdest_rnode_prefixes(rn, &p, &src_p);
	for (nh = re->nhe->nhg.nexthop; nh; nh = nh->next) {
		const struct evpn_nh_holder holder = { .p = *p,
						       .vrf_id = re->vrf_id,
						       .table_id = re->table };

		if (!nexthop_evpn_named(nh, &tenant, &vtep_ip))
			continue;
		look = evpn_look_of(looks, tenant);
		if (look && CHECK_FLAG(look->work, EVPN_LOOK_SETTLE))
			rib_evpn_next_hop_settle(tenant, &vtep_ip, &holder);
	}
}

/*
 * The groups that looks are about are decided again, then the routes, and with
 * them those on every group that has something to tell. A prefix that waits
 * already is queued all the same: its processing resolves only an entry that is
 * marked.
 */
static void evpn_looks_run(const struct evpn_looks_head *looks)
{
	const struct evpn_look *look, *table;
	struct rib_table_info *info;
	struct route_entry *re;
	struct route_node *rn;
	bool all = false, settle = false, routes = false, told = false, changed;

	frr_each (evpn_looks_const, looks, look) {
		all = all || CHECK_FLAG(look->work, EVPN_LOOK_ALL);
		settle = settle || CHECK_FLAG(look->work, EVPN_LOOK_SETTLE);
		routes = routes || CHECK_FLAG(look->work, ~EVPN_LOOK_GROUPS);
		told = zebra_nhg_evpn_look(look->tenant) || told ||
		       CHECK_FLAG(look->work, EVPN_LOOK_TOLD);
	}
	if (!routes && !told)
		return;

	frr_each_safe (rib_routed_tables, &routed_tables, info) {
		table = info->zvrf ? evpn_look_of(looks, zvrf_id(info->zvrf)) : NULL;
		for (rn = route_top(info->table); rn; rn = srcdest_route_next(rn)) {
			changed = false;
			RNODE_FOREACH_RE (rn, re) {
				if (settle)
					evpn_look_settle(looks, rn, re);
				if (!(re->nhe && CHECK_FLAG(re->nhe->flags, NEXTHOP_GROUP_TELLS)) &&
				    !evpn_look_means(looks, table, all, re))
					continue;
				SET_FLAG(re->status, ROUTE_ENTRY_CHANGED);
				changed = true;
			}
			if (changed)
				rib_queue_add(rn);
		}
	}
	if (told)
		zebra_nhg_told();
}

void rib_table_entry_comes(struct route_node *rn, struct route_entry *re)
{
	struct rib_table_info *info = srcdest_rnode_table_info(rn);

	route_entry_is_in(re, rn);
	if (info && !info->entries++)
		rib_routed_tables_add(&routed_tables, info);
}

static void rib_table_entry_goes(const struct route_node *rn, struct route_entry *re)
{
	struct rib_table_info *info = srcdest_rnode_table_info(rn);

	route_entry_is_in(re, NULL);
	if (info && !--info->entries)
		rib_routed_tables_del(&routed_tables, info);
}

/* Add RE to head of the route node. */
static void rib_link(struct route_node *rn, struct route_entry *re)
{
	rib_dest_t *dest;

	assert(re && rn);

	dest = rib_dest_from_rnode(rn);
	if (!dest) {
		dest = zebra_rib_create_dest(rn);

		if (IS_ZEBRA_DEBUG_RIB_DETAILED)
			rnode_debug(rn, re->vrf_id, "rn %p adding dest", rn);
	}

	re_list_add_head(&dest->routes, re);
	rib_table_entry_comes(rn, re);

	rib_queue_add(rn);
}

static void rib_addnode(struct route_node *rn, struct route_entry *re)
{
	/* RE node has been un-removed before route-node is processed.
	 * route_node must hence already be on the queue for processing..
	 */
	if (CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED)) {
		if (IS_ZEBRA_DEBUG_RIB)
			rnode_debug(rn, re->vrf_id, "rn %p, un-removed re %p",
				    (void *)rn, (void *)re);

		UNSET_FLAG(re->status, ROUTE_ENTRY_REMOVED);
		rib_evpn_next_hops_changed(rn, re);
		return;
	}
	rib_link(rn, re);
	rib_evpn_next_hops_changed(rn, re);
}

/*
 * rib_unlink
 *
 * Detach a rib structure from a route_node.
 *
 * Note that a call to rib_unlink() should be followed by a call to
 * rib_gc_dest() at some point. This allows a rib_dest_t that is no
 * longer required to be deleted.
 */
void rib_unlink(struct route_node *rn, struct route_entry *re)
{
	rib_dest_t *dest;

	assert(rn && re);

	if (IS_ZEBRA_DEBUG_RIB)
		rnode_debug(rn, re->vrf_id, "rn %p, re %p", (void *)rn,
			    (void *)re);

	/* an entry that was marked removed was looked at then */
	if (!CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
		rib_evpn_next_hops_changed(rn, re);

	dest = rib_dest_from_rnode(rn);

	re_list_del(&dest->routes, re);
	rib_table_entry_goes(rn, re);

	if (dest->selected_fib == re)
		dest->selected_fib = NULL;

	rib_re_nhg_free(re);

	zebra_rib_route_entry_free(re);
}

void rib_delnode(struct route_node *rn, struct route_entry *re)
{
	if (IS_ZEBRA_DEBUG_RIB)
		rnode_debug(rn, re->vrf_id, "rn %p, re %p, removing",
			    (void *)rn, (void *)re);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		route_entry_dump(&rn->p, NULL, re);

	SET_FLAG(re->status, ROUTE_ENTRY_REMOVED);
	rib_evpn_next_hops_changed(rn, re);

	rib_queue_add(rn);
}

/*
 * Helper that debugs a single nexthop within a route-entry
 */
void route_entry_dump_nh(const struct route_entry *re, const char *straddr,
			 const struct vrf *re_vrf, const struct nexthop *nexthop)
{
	char nhname[PREFIX_STRLEN];
	char backup_str[50];
	char wgt_str[50];
	char temp_str[10];
	char label_str[MPLS_LABEL_STRLEN];
	int i;
	struct interface *ifp;
	struct vrf *vrf = vrf_lookup_by_id(nexthop->vrf_id);

	ifp = if_lookup_by_index(nexthop->ifindex, nexthop->vrf_id);

	switch (nexthop->type) {
	case NEXTHOP_TYPE_BLACKHOLE:
		snprintf(nhname, sizeof(nhname), "Blackhole");
		break;
	case NEXTHOP_TYPE_IFINDEX:
		snprintf(nhname, sizeof(nhname), "%s",
			 ifp ? ifp->name : "Unknown");
		break;
	case NEXTHOP_TYPE_IPV4:
	case NEXTHOP_TYPE_IPV4_IFINDEX:
		inet_ntop(AF_INET, &nexthop->gate, nhname, INET6_ADDRSTRLEN);
		break;
	case NEXTHOP_TYPE_IPV6:
	case NEXTHOP_TYPE_IPV6_IFINDEX:
		inet_ntop(AF_INET6, &nexthop->gate, nhname, INET6_ADDRSTRLEN);
		break;
	}

	/* Label stack */
	label_str[0] = '\0';
	if (nexthop->nh_label && nexthop->nh_label->num_labels > 0) {
		mpls_label2str(nexthop->nh_label->num_labels,
			       nexthop->nh_label->label, label_str,
			       sizeof(label_str), nexthop->nh_label_type,
			       0 /*pretty*/);
		strlcat(label_str, ", ", sizeof(label_str));
	}

	backup_str[0] = '\0';
	if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_HAS_BACKUP)) {
		snprintf(backup_str, sizeof(backup_str), "backup ");
		for (i = 0; i < nexthop->backup_num; i++) {
			snprintf(temp_str, sizeof(temp_str), "%d, ",
				 nexthop->backup_idx[i]);
			strlcat(backup_str, temp_str, sizeof(backup_str));
		}
	}

	wgt_str[0] = '\0';
	if (nexthop->weight)
		snprintf(wgt_str, sizeof(wgt_str), "wgt %d,", nexthop->weight);

	zlog_debug("%s(%s): %s %s[%s:%d] %svrf %s(%u) %s%s with flags %s%s%s%s%s%s%s%s%s",
		   straddr, VRF_LOGNAME(re_vrf),
		   (nexthop->rparent ? "  NH" : "NH"), nhname, ifp ? ifp->name : "Unknown", nexthop->ifindex,
		   label_str, vrf ? vrf->name : "Unknown", nexthop->vrf_id,
		   wgt_str, backup_str,
		   (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_ACTIVE) ? "ACTIVE "
								    : ""),
		   (CHECK_FLAG(re->status, ROUTE_ENTRY_INSTALLED) ? "FIB " : ""),
		   (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_RECURSIVE)
			    ? "RECURSIVE "
			    : ""),
		   (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_ONLINK) ? "ONLINK "
								    : ""),
		   (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_DUPLICATE)
			    ? "DUPLICATE "
			    : ""),
		   (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_RNH_FILTERED)
			    ? "FILTERED "
			    : ""),
		   (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_HAS_BACKUP)
			    ? "BACKUP "
			    : ""),
		   (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_SRTE) ? "SRTE "
								  : ""),
		   (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_EVPN) ? "EVPN "
								  : ""));
}

/* This function dumps the contents of a given RE entry into
 * standard debug log. Calling function name and IP prefix in
 * question are passed as 1st and 2nd arguments.
 */
void _route_entry_dump(const char *func, union prefixconstptr pp,
		       union prefixconstptr src_pp,
		       const struct route_entry *re)
{
	const struct prefix *src_p = src_pp.p;
	bool is_srcdst = src_p && src_p->prefixlen;
	char straddr[PREFIX_STRLEN];
	char srcaddr[PREFIX_STRLEN];
	char flags_buf[128];
	char status_buf[128];
	struct nexthop *nexthop;
	struct vrf *vrf = vrf_lookup_by_id(re->vrf_id);
	struct nexthop_group *nhg;

	prefix2str(pp, straddr, sizeof(straddr));

	zlog_debug("%s: dumping RE entry %p for %s%s%s vrf %s(%u)", func,
		   (const void *)re, straddr,
		   is_srcdst ? " from " : "",
		   is_srcdst ? prefix2str(src_pp, srcaddr, sizeof(srcaddr))
			     : "",
		   VRF_LOGNAME(vrf), re->vrf_id);
	zlog_debug("%s(%s): uptime == %lu, type == %u, instance == %d, table == %d",
		   straddr, VRF_LOGNAME(vrf), (unsigned long)re->uptime,
		   re->type, re->instance, re->table);
	zlog_debug("%s(%s): metric == %u, mtu == %u, distance == %u, flags == %sstatus == %s",
		   straddr, VRF_LOGNAME(vrf), re->metric, re->mtu, re->distance,
		   zclient_dump_route_flags(re->flags, flags_buf, sizeof(flags_buf)),
		   zebra_rib_dump_re_status(re, status_buf, sizeof(status_buf)));
	zlog_debug("%s(%s): tag == %u, nexthop_num == %u, nexthop_active_num == %u",
		   straddr, VRF_LOGNAME(vrf), re->tag,
		   nexthop_group_nexthop_num(&(re->nhe->nhg)),
		   nexthop_group_active_nexthop_num(&(re->nhe->nhg)));

	/* Dump nexthops */
	for (ALL_NEXTHOPS(re->nhe->nhg, nexthop))
		route_entry_dump_nh(re, straddr, vrf, nexthop);

	nhg = zebra_nhg_get_backup_nhg(re->nhe);
	if (nhg) {
		zlog_debug("%s(%s): backup nexthops:", straddr,
			   VRF_LOGNAME(vrf));

		for (ALL_NEXTHOPS_PTR(nhg, nexthop))
			route_entry_dump_nh(re, straddr, vrf, nexthop);
	}

	zlog_debug("%s(%s): dump complete", straddr, VRF_LOGNAME(vrf));
}

static int rib_meta_queue_gr_run_add(struct meta_queue *mq, void *data)
{
	uint64_t curr, high;

	listnode_add(mq->subq[META_QUEUE_GR_RUN], data);
	mq->size++;
	atomic_fetch_add_explicit(&mq->total_metaq, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&mq->total_subq[META_QUEUE_GR_RUN], 1, memory_order_relaxed);
	curr = listcount(mq->subq[META_QUEUE_GR_RUN]);
	high = atomic_load_explicit(&mq->max_subq[META_QUEUE_GR_RUN], memory_order_relaxed);
	if (curr > high)
		atomic_store_explicit(&mq->max_subq[META_QUEUE_GR_RUN], curr, memory_order_relaxed);
	high = atomic_load_explicit(&mq->max_metaq, memory_order_relaxed);
	if (mq->size > high)
		atomic_store_explicit(&mq->max_metaq, mq->size, memory_order_relaxed);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("Graceful Run adding mq size %u", zrouter.mq->size);

	return 0;
}

static int rib_meta_queue_early_route_add(struct meta_queue *mq, void *data)
{
	struct zebra_early_route *ere = data;
	uint64_t curr, high;

	listnode_add(mq->subq[META_QUEUE_EARLY_ROUTE], data);
	if (!ere->deletion && rib_route_is_kernels(ere->re))
		early_kernels_add_tail(&early_kernels, ere);
	mq->size++;
	atomic_fetch_add_explicit(&mq->total_metaq, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&mq->total_subq[META_QUEUE_EARLY_ROUTE], 1, memory_order_relaxed);
	curr = listcount(mq->subq[META_QUEUE_EARLY_ROUTE]);
	high = atomic_load_explicit(&mq->max_subq[META_QUEUE_EARLY_ROUTE], memory_order_relaxed);
	if (curr > high)
		atomic_store_explicit(&mq->max_subq[META_QUEUE_EARLY_ROUTE], curr,
				      memory_order_relaxed);
	high = atomic_load_explicit(&mq->max_metaq, memory_order_relaxed);
	if (mq->size > high)
		atomic_store_explicit(&mq->max_metaq, mq->size, memory_order_relaxed);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED) {
		struct vrf *vrf = vrf_lookup_by_id(ere->re->vrf_id);

		zlog_debug("Route (%s:%u:%u)%pFX safi %s (%s) queued for processing into sub-queue %s mq size %u",
			   VRF_LOGNAME(vrf), ere->re->vrf_id, ere->re->table, &ere->p,
			   safi2str(ere->safi), ere->deletion ? "delete" : "add",
			   subqueue2str(META_QUEUE_EARLY_ROUTE), zrouter.mq->size);
	}

	return 0;
}

/* The routes of route_type for p that are on link of ifindex leave the queue. */
void rib_meta_queue_early_route_cleanup(const struct prefix *p, afi_t afi, safi_t safi,
					vrf_id_t vrf_id, uint32_t table, int route_type,
					ifindex_t ifindex)
{
	struct listnode *node, *nnode;
	struct zebra_early_route *ere;

	/* Iterate through the early route subqueue */
	for (ALL_LIST_ELEMENTS(zrouter.mq->subq[META_QUEUE_EARLY_ROUTE], node, nnode, ere)) {
		/* Check if this entry matches the prefix and route type */
		if (prefix_same(&ere->p, p) && ere->re->type == route_type && ere->afi == afi &&
		    ere->safi == safi && ere->re->vrf_id == vrf_id && ere->re->table == table &&
		    ere->re_nhe && connected_route_ifindex(ere->re_nhe->nhg.nexthop) == ifindex) {
			/* Remove from the list */
			list_delete_node(zrouter.mq->subq[META_QUEUE_EARLY_ROUTE], node);

			/* Update counters */
			meta_queue_item_gone(zrouter.mq);
			atomic_fetch_sub_explicit(&zrouter.mq->total_metaq, 1,
						  memory_order_relaxed);
			atomic_fetch_sub_explicit(&zrouter.mq->total_subq[META_QUEUE_EARLY_ROUTE],
						  1, memory_order_relaxed);

			if (IS_ZEBRA_DEBUG_RIB_DETAILED) {
				struct vrf *vrf = vrf_lookup_by_id(ere->re->vrf_id);

				zlog_debug("Route (%s:%u:%u)%pFX safi %s type %s(%d) removed from early route queue",
					   VRF_LOGNAME(vrf), vrf_id, ere->re->table, p,
					   safi2str(ere->safi), zebra_route_string(route_type),
					   route_type);
			}

			/* Free the early route memory */
			early_route_memory_free(ere);
		}
	}
}

int rib_queue_nhg_settle(void)
{
	struct meta_q_gr_run *item = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(*item));

	item->groups = true;
	return mq_add_handler(item, rib_meta_queue_gr_run_add);
}

int rib_add_gr_run(afi_t afi, vrf_id_t vrf_id, uint8_t proto, uint16_t instance,
		   int64_t stale_up_to, uint64_t stale_over)
{
	struct meta_q_gr_run *gr_run;

	gr_run = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(*gr_run));

	gr_run->afi = afi;
	gr_run->proto = proto;
	gr_run->vrf_id = vrf_id;
	gr_run->instance = instance;
	gr_run->stale_up_to = stale_up_to;
	gr_run->stale_over = stale_over;

	return mq_add_handler(gr_run, rib_meta_queue_gr_run_add);
}

static int rib_meta_queue_finished_startup_add(struct meta_queue *mq, void *data)
{
	uint64_t curr, high;

	listnode_add(mq->subq[META_QUEUE_FINISHED_STARTUP], data);
	mq->size++;
	atomic_fetch_add_explicit(&mq->total_metaq, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&mq->total_subq[META_QUEUE_FINISHED_STARTUP], 1,
				  memory_order_relaxed);
	curr = listcount(mq->subq[META_QUEUE_FINISHED_STARTUP]);
	high = atomic_load_explicit(&mq->max_subq[META_QUEUE_FINISHED_STARTUP],
				    memory_order_relaxed);
	if (curr > high)
		atomic_store_explicit(&mq->max_subq[META_QUEUE_FINISHED_STARTUP], curr,
				      memory_order_relaxed);
	high = atomic_load_explicit(&mq->max_metaq, memory_order_relaxed);
	if (mq->size > high)
		atomic_store_explicit(&mq->max_metaq, mq->size, memory_order_relaxed);

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("Finished Startup adding mq size %u", zrouter.mq->size);

	return 0;
}

void rib_add_finished_startup(void)
{
	void *data;

	data = XCALLOC(MTYPE_WQ_WRAPPER, 1);

	mq_add_handler(data, rib_meta_queue_finished_startup_add);
}

struct route_entry *zebra_rib_route_entry_new(vrf_id_t vrf_id, int type, uint16_t instance,
					      uint32_t flags, uint32_t nhe_id, uint32_t table_id,
					      uint32_t metric, uint32_t mtu, uint8_t distance,
					      route_tag_t tag)
{
	struct route_entry *re;

	re = XCALLOC(MTYPE_RE, sizeof(struct route_entry));
	re->type = type;
	re->instance = instance;
	re->distance = distance;
	re->flags = flags;
	re->metric = metric;
	re->mtu = mtu;
	re->table = table_id;
	re->vrf_id = vrf_id;
	re->uptime = monotime(NULL);
	/* the message of a client or of the kernel says otherwise */
	re->session = RIB_SESSION_ZEBRA;
	re->tag = tag;
	re->nhe_id = nhe_id;
	re->given_at = zebra_router_get_next_sequence();

	return re;
}

void zebra_rib_route_entry_free(struct route_entry *re)
{
	/* it left its table, and with that the list of its group */
	assert(!re->rn && !nhg_entries_anywhere(re));
	zapi_re_opaque_free(re);
	zebra_mpls_route_labels_free(re);
	XFREE(MTYPE_RE, re);
}

/*
 * Internal route-add implementation; there are a couple of different public
 * signatures. Callers in this path are responsible for the memory they
 * allocate: if they allocate a nexthop_group or backup nexthop info, they
 * must free those objects. If this returns < 0, an error has occurred and the
 * route_entry 're' has not been captured; the caller should free that also.
 *
 * -1 -> error
 *  0 -> Add
 *  1 -> update
 */
int rib_add_multipath_nhe(afi_t afi, safi_t safi, struct prefix *p, struct prefix_ipv6 *src_p,
			  struct route_entry *re, struct nhg_hash_entry *re_nhe, bool startup,
			  bool replace)
{
	struct zebra_early_route *ere;
	int ret;

	if (!re)
		return -1;

	assert(!src_p || !src_p->prefixlen || afi == AFI_IP6);

	ere = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(*ere));
	ere->afi = afi;
	ere->safi = safi;
	ere->p = *p;
	if (src_p)
		ere->src_p = *src_p;
	ere->src_p_provided = !!src_p;
	ere->re = re;
	ere->re_nhe = re_nhe;
	ere->startup = startup;
	ere->replace = replace;

	ret = mq_add_handler(ere, rib_meta_queue_early_route_add);
	if (ret == -1)
		XFREE(MTYPE_WQ_WRAPPER, ere);

	return ret;
}

/*
 * Add a single route.
 */
int rib_add_multipath(afi_t afi, safi_t safi, struct prefix *p, struct prefix_ipv6 *src_p,
		      struct route_entry *re, struct nexthop_group *ng, bool startup, bool replace)
{
	int ret;
	struct nhg_hash_entry nhe, *n;

	if (!re)
		return -1;

	/* We either need nexthop(s) or an existing nexthop id */
	if (ng == NULL && re->nhe_id == 0) {
		zebra_rib_route_entry_free(re);
		return -1;
	}

	/*
	 * Use a temporary nhe to convey info to the common/main api.
	 */
	zebra_nhe_init(&nhe, afi, (ng ? ng->nexthop : NULL));
	if (ng) {
		nhe.nhg.nexthop = ng->nexthop;

		if (RIB_SYSTEM_ROUTE(re))
			SET_FLAG(nhe.flags, NEXTHOP_GROUP_INITIAL_DELAY_INSTALL);
	} else if (re->nhe_id > 0) {
		nhe.id = re->nhe_id;
		SET_FLAG(nhe.flags, NEXTHOP_GROUP_RECEIVED_FROM_EXTERNAL);
	}

	n = zebra_nhe_copy(&nhe, 0);

	if (re->type == ZEBRA_ROUTE_KERNEL) {
		if (p->family == AF_INET6 &&
		    IN6_IS_ADDR_LINKLOCAL(&p->u.prefix6)) {
			zebra_nhg_free(n);
			zebra_rib_route_entry_free(re);
			return -1;
		}

		switch (connected_kernel_route_comes(re->vrf_id, re->table, p,
						     ng ? ng->nexthop : NULL)) {
		case CONNECTED_KERNEL_KEEP:
			break;
		case CONNECTED_KERNEL_ADOPT:
			re->type = ZEBRA_ROUTE_CONNECT;
			SET_FLAG(re->status, ROUTE_ENTRY_KERNEL_CONNECTED);
			break;
		case CONNECTED_KERNEL_DROP:
			zebra_nhg_free(n);
			zebra_rib_route_entry_free(re);
			return -1;
		}
	}

	if ((re->type == ZEBRA_ROUTE_KERNEL || re->type == ZEBRA_ROUTE_CONNECT ||
	     re->type == ZEBRA_ROUTE_LOCAL) &&
	    n->nhg.nexthop && n->nhg.nexthop->next == NULL && n->afi == AFI_UNSPEC)
		n->afi = afi;

	ret = rib_add_multipath_nhe(afi, safi, p, src_p, re, n, startup, replace);

	/* In error cases, free the route also */
	if (ret < 0) {
		zebra_nhg_free(n);
		zebra_rib_route_entry_free(re);
	}

	return ret;
}

void rib_delete_by_leaf(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type, unsigned short instance,
			const struct prefix *p, uint32_t table_id, const struct nexthop *leaf,
			uint32_t session)
{
	struct zebra_early_route *ere = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(*ere));

	ere->afi = afi;
	ere->safi = safi;
	ere->p = *p;
	ere->re = zebra_rib_route_entry_new(vrf_id, type, instance, 0, 0, table_id, 0, 0, 0, 0);
	ere->re->session = session;
	ere->leaf = nexthop_dup(leaf, NULL);
	ere->deletion = true;

	if (mq_add_handler(ere, rib_meta_queue_early_route_add) == -1)
		early_route_memory_free(ere);
}

static void rib_delete_given_at(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type,
				unsigned short instance, uint32_t flags, const struct prefix *p,
				const struct prefix_ipv6 *src_p, const struct nexthop *nh,
				uint32_t nhe_id, uint32_t table_id, uint32_t metric,
				uint8_t distance, bool fromkernel, uint64_t given_at)
{
	struct zebra_early_route *ere;
	struct route_entry *re = NULL;
	struct nhg_hash_entry *nhe = NULL;

	re = zebra_rib_route_entry_new(vrf_id, type, instance, flags, nhe_id,
				       table_id, metric, 0, distance, 0);

	if (nh) {
		nhe = zebra_nhg_alloc();
		nhe->nhg.nexthop = nexthop_dup(nh, NULL);
	}

	ere = XCALLOC(MTYPE_WQ_WRAPPER, sizeof(*ere));
	ere->afi = afi;
	ere->safi = safi;
	ere->p = *p;
	if (src_p)
		ere->src_p = *src_p;
	ere->src_p_provided = !!src_p;
	ere->re = re;
	ere->re_nhe = nhe;
	ere->startup = false;
	ere->deletion = true;
	ere->fromkernel = fromkernel;
	ere->of_given_at = given_at;

	if (mq_add_handler(ere, rib_meta_queue_early_route_add) == -1)
		early_route_memory_free(ere);
}

/*
 * The kernel dropped its route re, by the nexthops of nhe, and said nothing. It
 * can have been given the same one again since.
 */
static void rib_delete_dropped(afi_t afi, safi_t safi, const struct prefix *p,
			       const struct prefix_ipv6 *src_p, const struct route_entry *re,
			       const struct nhg_hash_entry *nhe)
{
	rib_delete_given_at(afi, safi, re->vrf_id, re->type, re->instance, re->flags, p, src_p,
			    nhe->nhg.nexthop, 0, re->table, re->metric, re->distance, true,
			    re->given_at);
}

void rib_delete(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type, unsigned short instance,
		uint32_t flags, const struct prefix *p, const struct prefix_ipv6 *src_p,
		const struct nexthop *nh, uint32_t nhe_id, uint32_t table_id, uint32_t metric,
		uint8_t distance, bool fromkernel)
{
	rib_delete_given_at(afi, safi, vrf_id, type, instance, flags, p, src_p, nh, nhe_id,
			    table_id, metric, distance, fromkernel, 0);

	if (fromkernel && type == ZEBRA_ROUTE_KERNEL && safi == SAFI_UNICAST)
		connected_kernel_route_goes(vrf_id, table_id, afi, p, src_p, nh, metric);
}


int rib_add(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type, unsigned short instance,
	    uint32_t flags, struct prefix *p, struct prefix_ipv6 *src_p, const struct nexthop *nh,
	    uint32_t nhe_id, uint32_t table_id, uint32_t metric, uint32_t mtu, uint8_t distance,
	    route_tag_t tag, bool startup, bool replace)
{
	struct route_entry *re = NULL;
	struct nexthop nexthop = {};
	struct nexthop_group ng = {};

	/* Allocate new route_entry structure. */
	re = zebra_rib_route_entry_new(vrf_id, type, instance, flags, nhe_id,
				       table_id, metric, mtu, distance, tag);

	/* If the owner of the route supplies a shared nexthop-group id,
	 * we'll use that. Otherwise, pass the nexthop along directly.
	 */
	if (!nhe_id) {
		/* Add nexthop. */
		nexthop = *nh;
		nexthop_group_add_sorted(&ng, &nexthop);
	}

	return rib_add_multipath(afi, safi, p, src_p, re, &ng, startup, replace);
}

static const char *rib_update_event2str(enum rib_update_event event)
{
	const char *ret = "UNKNOWN";

	switch (event) {
	case RIB_UPDATE_INTERFACE_DOWN:
		ret = "RIB_UPDATE_INTERFACE_DOWN";
		break;
	case RIB_UPDATE_KERNEL:
		ret = "RIB_UPDATE_KERNEL";
		break;
	case RIB_UPDATE_RMAP_CHANGE:
		ret = "RIB_UPDATE_RMAP_CHANGE";
		break;
	case RIB_UPDATE_OTHER:
		ret = "RIB_UPDATE_OTHER";
		break;
	case RIB_UPDATE_KERNEL_LAST_IPV4_ADDRESS_DELETED:
		ret = "RIB_UPDATE_KERNEL_LAST_IPV4_ADDRESS_DELETED";
		break;
	case RIB_UPDATE_MAX:
		break;
	}

	return ret;
}

/* A route the kernel has of its own, also where it is the connected one of an address. */
static bool rib_route_is_kernels(const struct route_entry *re)
{
	return re->type == ZEBRA_ROUTE_KERNEL ||
	       CHECK_FLAG(re->status, ROUTE_ENTRY_KERNEL_CONNECTED);
}

/*
 * We now keep kernel routes, but we don't have any
 * trigger events for them when they are implicitly
 * deleted. Since we are already looking at the routes
 * over the device on a down event let's look at
 * the few kernel routes we may have.
 * true: the kernel keeps it, false: a delete is queued for it
 */
static bool rib_update_handle_kernel_route_down_possibility(struct nhg_walk *walk,
							    struct route_node *rn,
							    struct route_entry *re)
{
	struct rib_table_info *rib_table = srcdest_rnode_table_info(rn);
	const struct prefix *p;
	const struct prefix_ipv6 *src_p;

	if (zebra_nhg_kernel_keeps_its_route(walk, re->nhe, rn->p.family, re->given_at))
		return true;

	srcdest_rnode_prefixes(rn, &p, (const struct prefix **)&src_p);
	rib_delete_dropped(rib_table->afi, rib_table->safi, p, src_p, re, re->nhe);
	return false;
}

/* A route of zebra's, which the kernel has by an answer */
static bool rib_route_is_installed(const struct route_entry *re)
{
	return !RIB_SYSTEM_ROUTE(re) && CHECK_FLAG(re->status, ROUTE_ENTRY_INSTALLED);
}

/*
 * The kernel dropped the route with the link of its last nexthop. Its daemon
 * need not notice, and need not be there.
 */
static bool rib_route_went_with_device(struct nhg_walk *walk, const struct route_entry *re)
{
	return rib_route_is_installed(re) &&
	       !zebra_nhg_kernel_keeps_route(walk, re->nhe, re->dplane_sequence);
}

/* The last walk that looked for routes with a nexthop whose device came. */
static uint64_t ways_walked_at;

/* A nexthop of the entry was not to be reached, and may be now: rib_process() says */
static bool rib_route_may_find_way(struct nhg_walk *walk, const struct route_entry *re)
{
	return CHECK_FLAG(re->status, ROUTE_ENTRY_NO_WAY) &&
	       !CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED) &&
	       zebra_nhg_way_may_be_back(walk, re->nhe, ways_walked_at);
}

/* The entry is not in the kernel nor on its way there, and has a device to go over */
static bool rib_route_can_come(struct nhg_walk *walk, const struct route_entry *re)
{
	return !CHECK_FLAG(re->status,
			   ROUTE_ENTRY_INSTALLED | ROUTE_ENTRY_QUEUED | ROUTE_ENTRY_REMOVED) &&
	       zebra_nhg_has_way_out(walk, re->nhe);
}

/*
 * The route is not in the kernel and could be, and is the one rib_process()
 * takes for it. To look at the prefix for any other entry is to send the one
 * in the FIB again, for ever where the kernel refuses that.
 */
static bool rib_route_is_missing(struct nhg_walk *walk, const struct route_node *rn,
				 const struct route_entry *re)
{
	return !RIB_SYSTEM_ROUTE(re) && rib_route_can_come(walk, re) && rib_chosen(rn) == re;
}

/*
 * A request for the prefix is answered, and dropped is the entry it was for
 * when the kernel dropped it since (NULL: it did not). What was on its way when
 * a device came back or went was left out then, it is looked at now. A refused
 * entry waits for its nexthops, see zebra_nhg_route_refused().
 */
static void rib_answer_done(struct route_node *rn, const struct route_entry *dropped)
{
	const rib_dest_t *dest = rib_dest_from_rnode(rn);
	struct route_entry *re;
	struct nhg_walk walk;
	bool missing = false;

	if (!dest)
		return;
	zebra_nhg_walk_start(&walk);
	RNODE_FOREACH_RE (rn, re)
		if ((re == dropped || re != dest->selected_fib) &&
		    rib_route_is_missing(&walk, rn, re))
			missing = true;
	zebra_nhg_walk_end(&walk);
	if (missing)
		rib_queue_add(rn);
}

/*
 * The group of the route that the kernel has. The selected entry answers with its
 * own group when it is that one, only another one is searched by its number.
 */
static struct nhg_hash_entry *rib_dest_kernel_nhe(const rib_dest_t *dest)
{
	const struct route_entry *fib = dest->selected_fib;

	if (fib && fib->nhe && fib->nhe->id == dest->kernel_nhe_id)
		return fib->nhe;
	return zebra_nhg_lookup_id(dest->kernel_nhe_id);
}

/*
 * The route that the kernel took last went with its device. No entry says so while
 * another one, or the same again, is with the dataplane or was refused.
 */
static bool rib_node_went_with_device(struct nhg_walk *walk, struct route_node *rn)
{
	const rib_dest_t *dest = rib_dest_from_rnode(rn);
	struct nhg_hash_entry *nhe;

	if (!dest || !dest->kernel.has)
		return false;
	nhe = rib_dest_kernel_nhe(dest);
	return nhe && !zebra_nhg_kernel_keeps_route(walk, nhe, dest->kernel_seq);
}

/* Schedule route nodes to be processed if they match the types */
static void rib_update_route_node(struct nhg_walk *walk, struct route_node *rn,
				  rib_update_types_t types, enum rib_update_event event)
{
	struct route_entry *re, *next;
	bool re_changed = false;
	/* the route of the last answer goes, also with a newer request on its way */
	bool went = event == RIB_UPDATE_INTERFACE_DOWN && rib_node_went_with_device(walk, rn);

	if (went)
		rib_node_dropped(rn);

	RNODE_FOREACH_RE_SAFE (rn, re, next) {
		if (event == RIB_UPDATE_INTERFACE_DOWN &&
		    (went ? rib_route_is_installed(re) : rib_route_went_with_device(walk, re))) {
			rib_node_dropped(rn);
			UNSET_FLAG(re->status, ROUTE_ENTRY_INSTALLED);
			went = true;
		} else if (event == RIB_UPDATE_KERNEL && rib_route_may_find_way(walk, re)) {
			SET_FLAG(re->status, ROUTE_ENTRY_CHANGED);
			re_changed = true;
		} else if (event == RIB_UPDATE_KERNEL && rib_route_is_missing(walk, rn, re))
			re_changed = true;
		else if ((event == RIB_UPDATE_INTERFACE_DOWN ||
			  event == RIB_UPDATE_KERNEL_LAST_IPV4_ADDRESS_DELETED) &&
			 rib_route_is_kernels(re) &&
			 types == rib_update_types_of(ZEBRA_ROUTE_KERNEL)) {
			/* one that stays may not be gone by while the link is without a carrier */
			if (rib_update_handle_kernel_route_down_possibility(walk, rn, re) &&
			    event == RIB_UPDATE_INTERFACE_DOWN) {
				SET_FLAG(re->status, ROUTE_ENTRY_CHANGED);
				re_changed = true;
			}
		} else if (rib_update_types_has(types, re->type) ||
			   (rib_route_is_kernels(re) &&
			    rib_update_types_has(types, ZEBRA_ROUTE_KERNEL))) {
			SET_FLAG(re->status, ROUTE_ENTRY_CHANGED);
			re_changed = true;
		}
	}

	/* where nothing is sent to the kernel no answer has who tracks it looked at */
	if (went)
		zebra_rib_queue_nht_look();
	/*
	 * Another entry can take the place of the one that went, or that has another
	 * device itself. One that the kernel refused before is tried as well.
	 */
	if (event == RIB_UPDATE_INTERFACE_DOWN)
		RNODE_FOREACH_RE (rn, re)
			re_changed = re_changed || rib_route_is_missing(walk, rn, re);

	if (re_changed)
		rib_queue_add(rn);
	else if (went)
		rib_redist_decide(rn);
}

/* Schedule routes of a particular table (address-family) based on event. */
static void rib_update_table_types(struct nhg_walk *walk, struct route_table *table,
				   enum rib_update_event event, rib_update_types_t types)
{
	struct route_node *rn;

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct zebra_vrf *zvrf;
		struct vrf *vrf;

		zvrf = table->info
			       ? ((struct rib_table_info *)table->info)->zvrf
			       : NULL;
		vrf = zvrf ? zvrf->vrf : NULL;

		zlog_debug("%s: %s VRF %s Table %u event %s Route types: 0x%" PRIx64, __func__,
			   table->info ? afi2str(((struct rib_table_info *)table->info)->afi)
				       : "Unknown",
			   VRF_LOGNAME(vrf), zvrf ? zvrf->table_id : 0,
			   rib_update_event2str(event), types);
	}

	/* Walk all routes and queue for processing, if appropriate for
	 * the trigger event.
	 */
	for (rn = route_top(table); rn; rn = srcdest_route_next(rn)) {
		/*
		 * Also a node that is queued: an entry can have to be decided
		 * again that the processing would not look at.
		 */
		switch (event) {
		case RIB_UPDATE_KERNEL:
			rib_update_route_node(walk, rn, rib_update_types_of(ZEBRA_ROUTE_KERNEL),
					      event);
			break;
		case RIB_UPDATE_RMAP_CHANGE:
		case RIB_UPDATE_OTHER:
			rib_update_route_node(walk, rn, types, event);
			break;
		/* rib_look_for_lost() */
		case RIB_UPDATE_INTERFACE_DOWN:
		case RIB_UPDATE_KERNEL_LAST_IPV4_ADDRESS_DELETED:
		case RIB_UPDATE_MAX:
			break;
		}
	}
}

void rib_update_table(struct route_table *table, enum rib_update_event event, int rtype)
{
	struct nhg_walk walk;

	zebra_nhg_walk_start(&walk);
	rib_update_table_types(&walk, table, event, rib_update_types_of(rtype));
	zebra_nhg_walk_end(&walk);
}

/*
 * The kernel drops its own routes with a device, and with the last IPv4 address
 * of one, and says nothing. rib_look_for_lost() finds those that are in a table.
 * For a route that still waits in the queue the delete the kernel did not
 * send is queued behind it, so what comes later is not touched.
 */
static void rib_early_routes_dropped(struct nhg_walk *walk)
{
	struct zebra_early_route *ere;
	const struct nhg_hash_entry *nhe;

	if (zebra_router_in_shutdown())
		return;

	frr_each (early_kernels, &early_kernels, ere) {
		const struct route_entry *re = ere->re;

		if (ere->dropped)
			continue;
		nhe = re->nhe_id ? zebra_nhg_lookup_id(re->nhe_id) : ere->re_nhe;
		if (!nhe ||
		    zebra_nhg_kernel_keeps_its_route(walk, nhe, ere->p.family, re->given_at))
			continue;
		ere->dropped = true;
		rib_delete_dropped(ere->afi, ere->safi, &ere->p,
				   ere->src_p_provided ? &ere->src_p : NULL, re, nhe);
	}
}

/* The delete of the kernel's own route re waits in the queue since an earlier look */
static bool rib_early_delete_waits(const struct route_entry *re)
{
	const struct zebra_early_route *ere;
	const struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(zrouter.mq->subq[META_QUEUE_EARLY_ROUTE], node, ere))
		if (ere->deletion && ere->of_given_at == re->given_at)
			return true;
	return false;
}

/* Whether the kernel dropped a route of the prefix, as rib_update_route_node() asks it */
static bool rib_node_has_lost(struct nhg_walk *walk, struct route_node *rn,
			      enum rib_update_event event)
{
	const bool down = event == RIB_UPDATE_INTERFACE_DOWN;
	const struct route_entry *re;

	if (down && rib_node_went_with_device(walk, rn))
		return true;
	RNODE_FOREACH_RE (rn, re)
		if ((down && rib_route_went_with_device(walk, re)) ||
		    (rib_route_is_kernels(re) &&
		     !zebra_nhg_kernel_keeps_its_route(walk, re->nhe, rn->p.family, re->given_at) &&
		     !rib_early_delete_waits(re)))
			return true;
	return false;
}

/* The prefixes that one loss concerns, each once */
struct rib_look {
	struct route_node **nodes; /* darr */
};

static void rib_look_at_node(struct rib_look *look, struct route_node *rn)
{
	rib_dest_t *dest = rib_dest_from_rnode(rn);

	if (CHECK_FLAG(dest->flags, RIB_DEST_LOOKED_AT))
		return;
	SET_FLAG(dest->flags, RIB_DEST_LOOKED_AT);
	*darr_append(look->nodes) = rn;
}

static void rib_look_at_users(struct nhg_hash_entry *nhe, void *arg)
{
	struct rib_look *look = arg;
	struct route_entry *re;
	rib_dest_t *dest;

	frr_each (nhg_entries, &nhe->entries, re)
		rib_look_at_node(look, re->rn);
	frr_each (nhg_prefixes, &nhe->prefixes, dest)
		rib_look_at_node(look, dest->rnode);
}

static struct rib_lost_check lost_check;

/* What a walk over all routes finds, and the look does not */
static void rib_look_compare(struct nhg_walk *walk, enum rib_update_event event)
{
	struct rib_table_info *info;
	const rib_dest_t *dest;
	struct route_node *rn;

	frr_each (rib_routed_tables, &routed_tables, info) {
		for (rn = route_top(info->table); rn; rn = srcdest_route_next(rn)) {
			dest = rib_dest_from_rnode(rn);
			if (!dest || CHECK_FLAG(dest->flags, RIB_DEST_LOOKED_AT) ||
			    !rib_node_has_lost(walk, rn, event))
				continue;
			lost_check.missed++;
			zlog_err("the look for lost routes misses %pRN in table %u", rn,
				 info->table_id);
		}
	}
}

/* Behind the look a chosen route of the prefix is not in the kernel, and nobody will try it */
static bool rib_node_is_left_out(struct nhg_walk *walk, const struct route_node *rn)
{
	const struct route_entry *re;

	if (CHECK_FLAG(rib_dest_from_rnode(rn)->flags, MQ_BIT_MASK))
		return false;
	RNODE_FOREACH_RE (rn, re)
		if (rib_route_is_missing(walk, rn, re))
			return true;
	return false;
}

void rib_lost_check_set(bool on)
{
	lost_check = (struct rib_lost_check){ .on = on };
}

struct rib_lost_check rib_lost_check_get(void)
{
	return lost_check;
}

/* How many entries are on the lists, and what of all of that is wrong */
struct rib_lists {
	unsigned long entries, wrong;
};

static void rib_lists_of_nhe(struct hash_bucket *bucket, void *arg)
{
	struct nhg_hash_entry *nhe = bucket->data;
	struct rib_lists *lists = arg;
	const struct route_entry *re;
	const rib_dest_t *dest;

	lists->entries += nhg_entries_count(&nhe->entries);
	frr_each (nhg_entries, &nhe->entries, re)
		lists->wrong += re->nhe != nhe;
	frr_each (nhg_prefixes, &nhe->prefixes, dest)
		lists->wrong += dest->kernel_nhe_id != nhe->id;
	lists->wrong += !zebra_nhg_over_is_right(nhe);
}

/* Each one on a list is right, and as many are on one as there have to be */
unsigned long rib_lists_wrong(void)
{
	struct rib_lists lists = {};
	unsigned long entries = 0;
	const struct nhg_hash_entry *nhe;
	const struct route_entry *re;
	struct rib_table_info *info;
	const rib_dest_t *dest;
	struct route_node *rn;

	hash_iterate(zrouter.nhgs_id, rib_lists_of_nhe, &lists);
	frr_each (rib_routed_tables, &routed_tables, info) {
		for (rn = route_top(info->table); rn; rn = srcdest_route_next(rn)) {
			dest = rib_dest_from_rnode(rn);
			if (!dest)
				continue;
			nhe = zebra_nhg_lookup_id(dest->kernel_nhe_id);
			/* another group can have the number since */
			lists.wrong += nhg_prefixes_anywhere(dest) !=
				       (nhe && nhe->numbered_at < dest->kernel_seq);
			/* the mark goes with the look */
			lists.wrong += !!CHECK_FLAG(dest->flags, RIB_DEST_LOOKED_AT);
			RNODE_FOREACH_RE (rn, re) {
				entries += !!re->nhe;
				lists.wrong += re->rn != rn;
			}
		}
	}
	return lists.wrong + (entries != lists.entries);
}

void rib_look_for_lost(const struct interface *ifp, enum rib_update_event event)
{
	const ifindex_t ifindex = ifp ? ifp->ifindex : IFINDEX_INTERNAL;
	struct rib_look look = {};
	struct nhg_walk walk;

	zebra_nhg_walk_start(&walk);
	rib_early_routes_dropped(&walk);
	/* first all of them, the lists change with what is done about a loss */
	zebra_nhg_concerned(ifindex, event == RIB_UPDATE_INTERFACE_DOWN, rib_look_at_users, &look);
	lost_check.looks++;
	lost_check.nodes += darr_len(look.nodes);
	if (lost_check.on)
		rib_look_compare(&walk, event);
	for (uint32_t i = 0; i < darr_len(look.nodes); i++) {
		UNSET_FLAG(rib_dest_from_rnode(look.nodes[i])->flags, RIB_DEST_LOOKED_AT);
		rib_update_route_node(&walk, look.nodes[i],
				      rib_update_types_of(ZEBRA_ROUTE_KERNEL), event);
		if (lost_check.on && event == RIB_UPDATE_INTERFACE_DOWN &&
		    rib_node_is_left_out(&walk, look.nodes[i])) {
			lost_check.missed++;
			zlog_err("the look for lost routes does not try %pRN again", look.nodes[i]);
		}
	}
	darr_free(look.nodes);
	zebra_nhg_walk_end(&walk);
}

static void rib_update_handle_vrf_all_types(enum rib_update_event event, rib_update_types_t types)
{
	struct rib_table_info *info;
	struct nhg_walk walk;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("%s: Handling VRF (ALL) event %s", __func__,
			   rib_update_event2str(event));

	zebra_nhg_walk_start(&walk);
	/*
	 * The routes of every VRF, not of the device's alone: a nexthop can be
	 * over a device of another VRF than its route.
	 */
	frr_each_safe (rib_routed_tables, &routed_tables, info)
		rib_update_table_types(&walk, info->table, event, types);
	zebra_nhg_walk_end(&walk);

	if (event == RIB_UPDATE_KERNEL)
		ways_walked_at = zebra_router_get_next_sequence();
}

void rib_update_handle_vrf_all(enum rib_update_event event, int rtype)
{
	rib_update_handle_vrf_all_types(event, rib_update_types_of(rtype));
}

/*
 * One walk per kind of event waits at a time, so that flapping interfaces
 * do not schedule a ton of them. Its book says which route types it walks.
 */
static struct event *t_rib_update_threads[RIB_UPDATE_MAX];
static struct rib_update_pending rib_update_pending[RIB_UPDATE_MAX];

static void rib_update_handler(struct event *thread)
{
	enum rib_update_event event = EVENT_VAL(thread);
	rib_update_types_t types = rib_update_run(&rib_update_pending[event]);

	/* the kernel dropped a group, and no device went */
	if (event == RIB_UPDATE_INTERFACE_DOWN)
		rib_look_for_lost(NULL, event);
	else
		rib_update_handle_vrf_all_types(event, types);
}

void rib_update_finish(void)
{
	int i;

	for (i = 0; i < RIB_UPDATE_MAX; i++) {
		event_cancel(&t_rib_update_threads[i]);
		rib_update_cancel(&rib_update_pending[i]);
	}
}

/* Schedule a RIB update event for all vrfs */
void rib_update(enum rib_update_event event, int type)
{
	if (zebra_router_in_shutdown())
		return;

	if (!rib_update_request(&rib_update_pending[event], type))
		return;

	event_add_event(zrouter.master, rib_update_handler, NULL, event,
			&t_rib_update_threads[event]);

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("%s: Scheduled VRF (ALL), event %s", __func__,
			   rib_update_event2str(event));
}

/* Delete self installed routes after zebra is relaunched.  */
void rib_sweep_table(struct route_table *table)
{
	struct route_node *rn;
	struct route_entry *re;
	struct route_entry *next;
	struct nexthop *nexthop;

	if (!table)
		return;

	if (IS_ZEBRA_DEBUG_RIB)
		zlog_debug("%s: starting", __func__);

	for (rn = route_top(table); rn; rn = srcdest_route_next(rn)) {
		RNODE_FOREACH_RE_SAFE (rn, re, next) {

			if (IS_ZEBRA_DEBUG_RIB)
				route_entry_dump(&rn->p, NULL, re);

			if (CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
				continue;

			if (!CHECK_FLAG(re->flags, ZEBRA_FLAG_SELFROUTE))
				continue;

			/*
			 * Only what zebra has from the kernel alone, no
			 * client sent it since zebra started.
			 */
			if (!rib_session_is_stale(re->session, RIB_CUT_ZEBRA_START))
				continue;

			/*
			 * So we are starting up and have received
			 * routes from the kernel that we have installed
			 * from a previous run of zebra but not cleaned
			 * up ( say a kill -9 )
			 * But since we haven't actually installed
			 * them yet( we received them from the kernel )
			 * we don't think they are active.
			 * So let's pretend they are active to actually
			 * remove them.
			 * In all honesty I'm not sure if we should
			 * mark them as active when we receive them
			 * This is startup only so probably ok.
			 *
			 * If we ever decide to move rib_sweep_table
			 * to a different spot (ie startup )
			 * this decision needs to be revisited
			 */
			SET_FLAG(re->status, ROUTE_ENTRY_INSTALLED);
			for (ALL_NEXTHOPS(re->nhe->nhg, nexthop))
				SET_FLAG(nexthop->flags, NEXTHOP_FLAG_FIB);

			/*
			 * At once, where nothing else is on its way: what the
			 * routes go by is swept behind them.
			 */
			re->unclaimed = true;
			if (rib_left_does(rn, re) == RIB_UNCLAIMED_ENDS)
				rib_uninstall_kernel(rn, re);
			rib_delnode(rn, re);
		}
	}

	if (IS_ZEBRA_DEBUG_RIB)
		zlog_debug("%s: ends", __func__);
}

/* Sweep all RIB tables.  */
void rib_sweep_route(struct event *t)
{
	struct vrf *vrf;
	struct zebra_vrf *zvrf;

	zrouter.rib_sweep_time = monotime(NULL);
	/* TODO: Change to debug */
	zlog_info("Sweeping the RIB for stale routes...");

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		if ((zvrf = vrf->info) == NULL)
			continue;

		rib_sweep_table(zvrf->table[AFI_IP][SAFI_UNICAST]);
		rib_sweep_table(zvrf->table[AFI_IP6][SAFI_UNICAST]);
	}

	zebra_router_sweep_route();
	zebra_router_sweep_nhgs();
	/* behind the last route that can go by them */
	zebra_vxlan_svd_nh_swept();
	zebra_evpn_nh_sweep();
	zebra_evpn_stale_entries_cleanup(RIB_CUT_ZEBRA_START);

	/* behind the last withdrawal of a stale route */
	zsend_redistribute_ends_swept();
}

static bool rib_sweep_is_for(const struct rib_sweep *sweep, afi_t afi, safi_t safi)
{
	if (sweep->afi != AFI_UNSPEC && sweep->afi != afi)
		return false;
	return sweep->safis == RIB_SWEEP_EVERY_SAFI ||
	       (sweep->safis == RIB_SWEEP_UNICAST) == (safi == SAFI_UNICAST);
}

static bool rib_sweep_is_for_vrf(const struct rib_sweep *sweep, vrf_id_t vrf_id)
{
	return !sweep->of_vrf || sweep->of_vrf(sweep, vrf_id);
}

/* whether the client's entry is stale, in a family and a VRF the sweep is for */
static bool rib_sweep_takes(const struct rib_sweep *sweep, const struct route_entry *re)
{
	return re->type == sweep->proto && re->instance == sweep->instance &&
	       re->session >= sweep->first && rib_session_is_stale(re->session, sweep->cut);
}

static unsigned long rib_sweep_table_of_client(const struct rib_sweep *sweep,
					       struct route_table *table, unsigned long max)
{
	struct rib_table_info *info = rib_table_info(table);
	struct route_entry *re, *next;
	struct nexthop *nexthop;
	struct route_node *rn;
	bool has_routes = false, has_several_vrfs = false, meant = false;
	vrf_id_t vrf_id = VRF_UNKNOWN;
	unsigned long n = 0;

	for (rn = route_top(table); rn; rn = srcdest_route_next(rn)) {
		RNODE_FOREACH_RE_SAFE (rn, re, next) {
			if (!has_routes || re->vrf_id != vrf_id) {
				has_several_vrfs = has_routes;
				has_routes = true;
				vrf_id = re->vrf_id;
				meant = rib_sweep_is_for_vrf(sweep, vrf_id);
			}
			if (!meant || CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED) ||
			    !rib_sweep_takes(sweep, re))
				continue;
			/* one that zebra read from the kernel is not marked as installed */
			if (CHECK_FLAG(re->flags, ZEBRA_FLAG_SELFROUTE)) {
				SET_FLAG(re->status, ROUTE_ENTRY_INSTALLED);
				for (ALL_NEXTHOPS(re->nhe->nhg, nexthop))
					SET_FLAG(nexthop->flags, NEXTHOP_FLAG_FIB);
				re->unclaimed = rib_is_restored(re);
			}
			rib_delnode(rn, re);
			if (++n == max) {
				route_unlock_node(rn);
				return n;
			}
		}
	}

	/* the whole table was seen: what it has is known again */
	info->has_routes = has_routes;
	info->has_several_vrfs = has_several_vrfs;
	info->routes_vrf = vrf_id;
	return n;
}

unsigned long rib_sweep_client(const struct rib_sweep *sweep, unsigned long max)
{
	struct zebra_router_table *zrt;
	unsigned long n = 0;

	RB_FOREACH (zrt, zebra_router_table_head, &zrouter.tables) {
		struct rib_table_info *info = rib_table_info(zrt->table);

		if (!rib_sweep_is_for(sweep, zrt->afi, zrt->safi))
			continue;
		/* a walk over each table of each VRF would cost all routes at each sweep */
		if (!info->has_several_vrfs &&
		    !(info->zvrf && rib_sweep_is_for_vrf(sweep, zvrf_id(info->zvrf))) &&
		    !(info->has_routes && rib_sweep_is_for_vrf(sweep, info->routes_vrf)))
			continue;
		n += rib_sweep_table_of_client(sweep, zrt->table, max ? max - n : 0);
		if (max && n == max)
			break;
	}

	return n;
}

/*
 * A delete stays: it names what the session itself said, for nothing of a
 * session is heard any more once the next one said HELLO.
 */
void rib_sweep_client_queued(const struct rib_sweep *sweep)
{
	struct list *l = zrouter.mq ? zrouter.mq->subq[META_QUEUE_EARLY_ROUTE] : NULL;
	struct listnode *node, *nnode;
	struct zebra_early_route *ere;

	if (!l)
		return;
	for (ALL_LIST_ELEMENTS(l, node, nnode, ere)) {
		if (ere->deletion || !rib_sweep_is_for(sweep, ere->afi, ere->safi) ||
		    !rib_sweep_takes(sweep, ere->re) ||
		    !rib_sweep_is_for_vrf(sweep, ere->re->vrf_id))
			continue;
		early_route_memory_free(ere);
		list_delete_node(l, node);
		meta_queue_item_gone(zrouter.mq);
	}
}

/* Close RIB and clean up kernel routes. */
void rib_close_table(struct route_table *table)
{
	struct route_node *rn;
	rib_dest_t *dest;

	if (!table)
		return;

	for (rn = route_top(table); rn; rn = srcdest_route_next(rn)) {
		dest = rib_dest_from_rnode(rn);

		if (dest && dest->selected_fib) {
			rib_uninstall_kernel(rn, dest->selected_fib);
			dest->selected_fib = NULL;
		}
	}
}

/*
 * The context sent up from the dplane may be a context
 * that has been generated by the zebra master pthread
 * or it may be a context generated from a event in
 * either the kernel dplane code or the fpm dplane
 * code.  In which case the tableid and vrfid may
 * not be fully known and we have to figure it out
 * when the context hits the master pthread.
 * since this is the *starter* spot for that let
 * us do a bit of work on each one to see if any
 * massaging is needed
 */
static inline void zebra_rib_translate_ctx_from_dplane(struct zebra_dplane_ctx *ctx)
{
	uint32_t tableid = dplane_ctx_get_table(ctx);
	vrf_id_t vrfid = dplane_ctx_get_vrf(ctx);
	enum dplane_op_e op = dplane_ctx_get_op(ctx);

	if (vrfid == VRF_UNKNOWN)
		dplane_ctx_set_vrf(ctx, zebra_vrf_lookup_by_table(tableid));
	else if ((op == DPLANE_OP_ROUTE_INSTALL || op == DPLANE_OP_ROUTE_UPDATE ||
		  op == DPLANE_OP_ROUTE_DELETE) &&
		 tableid == ZEBRA_ROUTE_TABLE_UNKNOWN)
		dplane_ctx_set_table(ctx, zebra_vrf_lookup_tableid(vrfid));
}

/*
 * Process system route updates from the dataplane context.
 * These are routes learned from the kernel that need to be
 * added to or deleted from the zebra RIB.
 */
static void rib_process_sys_route(struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op = dplane_ctx_get_op(ctx);
	afi_t afi = dplane_ctx_get_afi(ctx);
	vrf_id_t vrf_id = dplane_ctx_get_vrf(ctx);
	uint32_t table = dplane_ctx_get_table(ctx);
	int proto = dplane_ctx_get_type(ctx);
	uint32_t flags = dplane_ctx_get_flags(ctx);
	uint8_t distance = dplane_ctx_get_distance(ctx);
	const struct prefix *prefix = dplane_ctx_get_dest(ctx);
	const char *ifname = dplane_ctx_get_ifname(ctx);
	ifindex_t ifindex = IFINDEX_INTERNAL;
	struct nexthop_group *ng = NULL;
	struct nexthop *nexthop;
	struct route_entry *re = NULL;

	/* Look up interface by name if specified */
	if (ifname && ifname[0] != '\0') {
		struct interface *ifp = if_lookup_by_name(ifname, vrf_id);

		if (ifp)
			ifindex = ifp->ifindex;
	}

	if (op == DPLANE_OP_SYS_ROUTE_ADD) {
		/* Create route entry */
		re = zebra_rib_route_entry_new(vrf_id, proto, 0, flags, 0, table, 0, 0, distance,
					       0);
		re->session = RIB_SESSION_KERNEL;

		/* Create nexthop group and copy nexthops from context */
		ng = nexthop_group_new();
		copy_nexthops(&ng->nexthop, dplane_ctx_get_ng(ctx)->nexthop, NULL);

		/* Resolve IFINDEX_INTERNAL placeholders if we found the interface */
		if (ifindex > 0) {
			for (ALL_NEXTHOPS_PTR(ng, nexthop)) {
				if (nexthop->ifindex == IFINDEX_INTERNAL)
					nexthop->ifindex = ifindex;
			}
		}

		rib_add_multipath(afi, SAFI_UNICAST, (struct prefix *)prefix, NULL, re, ng, false,
				  dplane_ctx_route_get_replace(ctx));
	} else if (op == DPLANE_OP_SYS_ROUTE_DELETE) {
		rib_delete(afi, SAFI_UNICAST, vrf_id, proto, 0, flags, prefix, NULL, NULL, 0,
			   table, 0, distance, false);
	}
}

static void rib_process_dplane_results(struct event *event);

static void dplane_results_event_add(void)
{
#ifdef DEV_BUILD
	if (atomic_load_explicit(&dplane_results_plugged, memory_order_relaxed))
		return;
#endif

	event_add_event(zrouter.master, rib_process_dplane_results, NULL, 0, &t_dplane);
}

#ifdef DEV_BUILD
void zebra_rib_dplane_results_plug(void)
{
	atomic_store_explicit(&dplane_results_plugged, true, memory_order_relaxed);
	event_cancel(&t_dplane);
}

void zebra_rib_dplane_results_unplug(void)
{
	atomic_store_explicit(&dplane_results_plugged, false, memory_order_relaxed);
	dplane_results_event_add();
}
#endif

/*
 * Interpret a kernel unicast-route notification encoded by the dplane
 * pthread and add/delete it on the zebra pthread. VRF lookup, table
 * validation, leftover self-route ignore, and interface/VRF resolution
 * for nexthops all belong here — the dplane is only the decoder.
 */
static void rib_process_kernel_route_notif(struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op = dplane_ctx_get_op(ctx);
	vrf_id_t vrf_id = dplane_ctx_get_vrf(ctx);
	uint32_t table = dplane_ctx_get_table(ctx);
	uint32_t flags = dplane_ctx_get_flags(ctx);
	bool startup = dplane_ctx_get_startup(ctx);
	bool selfroute = CHECK_FLAG(flags, ZEBRA_FLAG_SELFROUTE);
	int proto = dplane_ctx_get_type(ctx);
	uint32_t nhe_id = dplane_ctx_get_nhg_id(ctx);
	uint32_t metric = dplane_ctx_get_metric(ctx);
	uint32_t mtu = dplane_ctx_get_mtu(ctx);
	uint8_t distance = dplane_ctx_get_distance(ctx);
	route_tag_t tag = dplane_ctx_get_tag(ctx);
	afi_t afi = dplane_ctx_get_afi(ctx);
	const struct prefix *p = dplane_ctx_get_dest(ctx);
	const struct prefix *src = dplane_ctx_get_src(ctx);
	struct prefix src_p = {};
	struct nexthop_group *ng = NULL;
	const struct nexthop_group *ctx_ng;
	struct nexthop *nexthop;
	struct interface *ifp;
	uint16_t nhop_num = 0;

	if (!startup && selfroute && op == DPLANE_OP_ROUTE_INSTALL && !zrouter.zav.asic_offloaded) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("Route type: %d Received that we think we have originated, ignoring",
				   proto);
		return;
	}

	if (vrf_id == VRF_DEFAULT) {
		if (!is_zebra_valid_kernel_table(table) && !is_zebra_main_routing_table(table)) {
			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug("Route %s unable to parse table received %u, ignoring",
					   dplane_op2str(op), table);
			return;
		}
	}

	if (src)
		src_p = *src;

	ctx_ng = dplane_ctx_get_ng(ctx);
	if (!nhe_id && ctx_ng && ctx_ng->nexthop) {
		ng = nexthop_group_new();
		copy_nexthops(&ng->nexthop, ctx_ng->nexthop, NULL);

		for (ALL_NEXTHOPS_PTR(ng, nexthop)) {
			if (!nexthop->ifindex) {
				nexthop->vrf_id = vrf_id;
				continue;
			}

			ifp = if_lookup_by_index_per_ns(zebra_ns_get(), nexthop->ifindex);
			if (ifp)
				nexthop->vrf_id = ifp->vrf->vrf_id;
			else {
				flog_warn(EC_ZEBRA_UNKNOWN_INTERFACE,
					  "%s: Unknown interface %u specified, defaulting to VRF_DEFAULT",
					  __func__, nexthop->ifindex);
				nexthop->vrf_id = VRF_DEFAULT;
			}
		}
		nhop_num = nexthop_group_nexthop_num(ng);
	}

	if (IS_ZEBRA_DEBUG_KERNEL) {
		char buf2[PREFIX_STRLEN];

		zlog_debug("%s %pFX%s%s vrf %s(%u) table_id: %u metric: %d Admin Distance: %d",
			   dplane_op2str(op), p, src_p.prefixlen ? " from " : "",
			   src_p.prefixlen ? prefix2str(&src_p, buf2, sizeof(buf2)) : "",
			   vrf_id_to_name(vrf_id), vrf_id, table, metric, distance);
	}

	if (op == DPLANE_OP_ROUTE_INSTALL || op == DPLANE_OP_ROUTE_UPDATE) {
		struct route_entry *re;

		if (!nhe_id)
			zserv_nexthop_num_warn(__func__, p, nhop_num);

		if (nhe_id || ng) {
			re = zebra_rib_route_entry_new(vrf_id, proto, 0, flags, nhe_id, table,
						       metric, mtu, distance, tag);
			re->session = RIB_SESSION_KERNEL;
			rib_add_multipath(afi, SAFI_UNICAST, (struct prefix *)p,
					  (struct prefix_ipv6 *)&src_p, re, ng, startup,
					  dplane_ctx_route_get_replace(ctx));
		} else {
			zlog_err("%s: %pFX multipath RTM_NEWROUTE has a invalid nexthop group from the kernel",
				 __func__, p);
		}
	} else {
		const struct nexthop *nh = NULL;

		if (!nhe_id && nhop_num == 1)
			nh = ng->nexthop;

		rib_delete(afi, SAFI_UNICAST, vrf_id, proto, 0, flags, p, (struct prefix_ipv6 *)&src_p,
			   nh, nhe_id, table, metric, distance, true);
	}

	if (ng)
		nexthop_group_delete(&ng);
}

/*
 * Interpret a kernel nexthop notification encoded by the dplane pthread
 * and install/delete it on the zebra pthread.
 */
static void zebra_nhg_process_kernel_notif(struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op = dplane_ctx_get_op(ctx);
	uint32_t id = dplane_ctx_get_nhe_id(ctx);
	vrf_id_t vrf_id = dplane_ctx_get_nhe_vrf_id(ctx);
	afi_t afi = dplane_ctx_get_nhe_afi(ctx);
	int type = dplane_ctx_get_nhe_type(ctx);
	bool startup = dplane_ctx_get_startup(ctx);
	uint16_t grp_count = dplane_ctx_get_nhe_nh_grp_count(ctx);
	const struct nhg_resilience *nhgr = dplane_ctx_get_nhe_resilience(ctx);

	if (op == DPLANE_OP_NH_DELETE) {
		zebra_nhg_kernel_del(id, vrf_id);
		return;
	}

	if (grp_count) {
		const struct nh_grp *grp = dplane_ctx_get_nhe_nh_grp(ctx);

		if (zebra_nhg_kernel_find(id, NULL, (struct nh_grp *)grp, grp_count, vrf_id, afi,
					  type, startup, (struct nhg_resilience *)nhgr))
			return;
	} else {
		const struct nexthop *ctx_nh = dplane_ctx_get_nhe_nh(ctx);
		struct nexthop nh;
		const mpls_label_t *labels;
		uint16_t label_count;
		struct interface *ifp = NULL;

		if (!ctx_nh) {
			flog_warn(EC_ZEBRA_BAD_NHG_MESSAGE,
				  "Invalid Nexthop message received from the kernel with ID (%u)",
				  id);
			return;
		}

		nh = *ctx_nh;

		labels = dplane_ctx_get_nhe_labels(ctx);
		label_count = dplane_ctx_get_nhe_label_count(ctx);
		if (label_count)
			nexthop_add_labels(&nh, ZEBRA_LSP_STATIC, label_count, labels);

		if (nh.type == NEXTHOP_TYPE_BLACKHOLE) {
			nh.vrf_id = VRF_DEFAULT;
		} else if (nh.ifindex) {
			ifp = if_lookup_by_index_per_ns(zebra_ns_get(), nh.ifindex);

			if (ifp)
				nh.vrf_id = ifp->vrf->vrf_id;
			else {
				flog_warn(EC_ZEBRA_UNKNOWN_INTERFACE,
					  "%s: Unknown nexthop interface %u received, defaulting to VRF_DEFAULT",
					  __func__, nh.ifindex);
				nh.vrf_id = VRF_DEFAULT;
			}
		} else {
			/* a gateway alone has no interface */
			nh.vrf_id = vrf_id;
		}

		vrf_id = nh.vrf_id;

		zebra_nhg_kernel_find(id, &nh, NULL, 0, vrf_id, afi, type, startup,
				      (struct nhg_resilience *)nhgr);
	}
}

/*
 * Handle results from the dataplane system. Dequeue update context
 * structs, dispatch to appropriate internal handlers.
 */
static void rib_process_dplane_results(struct event *event)
{
	struct zebra_dplane_ctx *ctx;
	struct dplane_ctx_list_head ctxlist;
	bool shut_p = false;
	uint32_t work_left_to_do = 0;

#ifdef HAVE_SCRIPTING
	char *script_name =
		frrscript_names_get_script_name(ZEBRA_ON_RIB_PROCESS_HOOK_CALL);

	int ret = 1;
	struct frrscript *fs = NULL;

	if (script_name) {
		fs = frrscript_new(script_name);
		if (fs)
			ret = frrscript_load(fs, ZEBRA_ON_RIB_PROCESS_HOOK_CALL,
					     NULL);
	}
#endif /* HAVE_SCRIPTING */

	/* Dequeue a list of completed updates with one lock/unlock cycle */

	do {
		int limit = zebra_dplane_get_work_limit();

		dplane_ctx_q_init(&ctxlist);

		/* Take lock controlling queue of results */
		frr_with_mutex (&dplane_mutex) {
			/* Dequeue list of context structs */
			work_left_to_do = dplane_ctx_list_append_count_max(&ctxlist, &rib_dplane_q,
									   limit);
		}

		/* Dequeue context block */
		ctx = dplane_ctx_dequeue(&ctxlist);

		/* If we've emptied the results queue, we're done */
		if (ctx == NULL)
			break;

		/* If zebra is shutting down, avoid processing results,
		 * just drain the results queue.
		 */
		shut_p = atomic_load_explicit(&zrouter.in_shutdown,
					      memory_order_relaxed);
		if (shut_p) {
			while (ctx) {
				dplane_ctx_fini(&ctx);

				ctx = dplane_ctx_dequeue(&ctxlist);
			}

			continue;
		}

		while (ctx) {
			zebra_rib_translate_ctx_from_dplane(ctx);

			/* a tagged result goes to its requester alone */
			if (zevpn_req_route(ctx)) {
				dplane_ctx_fini(&ctx);
				ctx = dplane_ctx_dequeue(&ctxlist);
				continue;
			}

#ifdef HAVE_SCRIPTING
			if (ret == 0)
				frrscript_call(fs,
					       ZEBRA_ON_RIB_PROCESS_HOOK_CALL,
					       ("ctx", ctx));
#endif /* HAVE_SCRIPTING */

			switch (dplane_ctx_get_op(ctx)) {
			case DPLANE_OP_ROUTE_INSTALL:
			case DPLANE_OP_ROUTE_UPDATE:
			case DPLANE_OP_ROUTE_DELETE:
				/* Bit of special case for route updates
				 * that were generated by async notifications:
				 * we don't want to continue processing these
				 * in the rib.
				 */
				if (dplane_ctx_get_route_notif(ctx))
					rib_process_kernel_route_notif(ctx);
				else if (dplane_ctx_get_notif_provider(ctx) == 0)
					rib_process_result(ctx);
				break;

			case DPLANE_OP_ROUTE_NOTIFY:
				rib_process_dplane_notify(ctx);
				break;

			case DPLANE_OP_NH_INSTALL:
			case DPLANE_OP_NH_UPDATE:
			case DPLANE_OP_NH_DELETE:
				if (dplane_ctx_get_nhe_notif(ctx))
					zebra_nhg_process_kernel_notif(ctx);
				else
					zebra_nhg_dplane_result(ctx);
				break;

			case DPLANE_OP_LSP_INSTALL:
			case DPLANE_OP_LSP_UPDATE:
			case DPLANE_OP_LSP_DELETE:
				/* Bit of special case for LSP updates
				 * that were generated by async notifications:
				 * we don't want to continue processing these.
				 */
				if (dplane_ctx_get_notif_provider(ctx) == 0)
					zebra_mpls_lsp_dplane_result(ctx);
				break;

			case DPLANE_OP_LSP_NOTIFY:
				zebra_mpls_process_dplane_notify(ctx);
				break;

			case DPLANE_OP_PW_INSTALL:
			case DPLANE_OP_PW_UNINSTALL:
				zebra_pw_handle_dplane_results(ctx);
				break;

			case DPLANE_OP_SYS_ROUTE_ADD:
			case DPLANE_OP_SYS_ROUTE_DELETE:
				rib_process_sys_route(ctx);
				break;

			case DPLANE_OP_NH_FDB_NOTIFY:
				zebra_evpn_nh_told(ctx);
				break;

			case DPLANE_OP_RULE_ADD:
			case DPLANE_OP_RULE_DELETE:
			case DPLANE_OP_RULE_UPDATE:
				if (dplane_ctx_get_rule_notif(ctx))
					zebra_pbr_process_kernel_notif(ctx);
				else
					zebra_pbr_dplane_result(ctx);
				break;

			case DPLANE_OP_IPTABLE_ADD:
			case DPLANE_OP_IPTABLE_DELETE:
			case DPLANE_OP_IPSET_ADD:
			case DPLANE_OP_IPSET_DELETE:
			case DPLANE_OP_IPSET_ENTRY_ADD:
			case DPLANE_OP_IPSET_ENTRY_DELETE:
				zebra_pbr_dplane_result(ctx);
				break;

			case DPLANE_OP_INTF_ADDR_ADD:
			case DPLANE_OP_INTF_ADDR_DEL:
			case DPLANE_OP_INTF_INSTALL:
			case DPLANE_OP_INTF_UPDATE:
			case DPLANE_OP_INTF_DELETE:
				zebra_if_dplane_result(ctx);
				/* the links and addresses the IRBs are bound to */
				zsvc_irb_devices_schedule();
				break;

			case DPLANE_OP_INTF_NETCONFIG:
			case DPLANE_OP_INTF_SPEED_GET:
				/* no binding reads a netconf setting or a speed */
				zebra_if_dplane_result(ctx);
				break;

			case DPLANE_OP_TC_QDISC_INSTALL:
			case DPLANE_OP_TC_QDISC_UNINSTALL:
			case DPLANE_OP_TC_CLASS_ADD:
			case DPLANE_OP_TC_CLASS_DELETE:
			case DPLANE_OP_TC_CLASS_UPDATE:
			case DPLANE_OP_TC_FILTER_ADD:
			case DPLANE_OP_TC_FILTER_DELETE:
			case DPLANE_OP_TC_FILTER_UPDATE:
				zebra_tc_dplane_result(ctx);
				break;

			case DPLANE_OP_TC_QDISC_NOTIFY:
				zebra_tc_qdisc_handle_notify(ctx);
				break;

			case DPLANE_OP_TC_FILTER_NOTIFY:
				zebra_tc_filter_handle_notify(ctx);
				break;

			case DPLANE_OP_ADDR_INSTALL:
			case DPLANE_OP_ADDR_UNINSTALL:
				zebra_if_addr_result(ctx);
				(void)zvown_addr_answer(ctx);
				break;

			/* Some op codes not handled here */
			case DPLANE_OP_MAC_INSTALL:
			case DPLANE_OP_MAC_DELETE:
			case DPLANE_OP_BR_PORT_UPDATE:
			case DPLANE_OP_SRV6_ENCAP_SRCADDR_SET:
			case DPLANE_OP_NONE:
				break;
			case DPLANE_OP_STARTUP_STAGE:
				zebra_ns_startup_continue(ctx);
				break;

			case DPLANE_OP_VLAN_INSTALL:
				zevpn_port_bell(dplane_ctx_get_vlan_ifindex(ctx));
				zsvc_irb_devices_schedule();
				break;

			case DPLANE_OP_VLAN_DELETE:
				zevpn_port_bell(dplane_ctx_get_vlan_ifindex(ctx));
				zebra_if_bridge_vlans_del(ctx);
				zsvc_irb_devices_schedule();
				break;

			case DPLANE_OP_TUNNEL_NOTIFY:
				zebra_tunnel_dplane_result(ctx);
				zsvc_irb_devices_schedule();
				break;

			case DPLANE_OP_NEIGH_IP_INSTALL:
			case DPLANE_OP_NEIGH_IP_DELETE:
			case DPLANE_OP_NEIGH_INSTALL:
			case DPLANE_OP_NEIGH_UPDATE:
			case DPLANE_OP_NEIGH_DELETE:
			case DPLANE_OP_NEIGH_DISCOVER:
				zebra_neigh_dplane_update(ctx);
				break;

			case DPLANE_OP_FDB_READ:
			case DPLANE_OP_NEIGH_READ:
				zebra_vxlan_evpn_replay_read_done(ctx);
				break;
			case DPLANE_OP_TC_QDISC_READ:
				zebra_tc_qdisc_read_result(ctx);
				break;
			case DPLANE_OP_TC_FILTER_READ:
				zebra_tc_filter_read_result(ctx);
				break;
			case DPLANE_OP_PORT_VLAN_READ:
				zevpn_port_answer(ctx);
				break;
			case DPLANE_OP_TC_OWN:
			case DPLANE_OP_FDB_DEV_SET:
			case DPLANE_OP_FDB_BR_SET:
			case DPLANE_OP_NEIGH_SET:
			case DPLANE_OP_NH_FDB_SET:
			case DPLANE_OP_VTEP_ADD:
			case DPLANE_OP_VTEP_DELETE:
				/* a tagged one, its requester had it above */
				break;
			case DPLANE_OP_MACVLAN:
				zvown_link_answer(ctx);
				break;
			case DPLANE_OP_INTF_PROTODOWN_READ:
				/* it moves no binding: it tells nobody but the loop that looks */
				if (!zvown_look_answer(ctx))
					zebra_if_pd_look_result(ctx);
				break;
			} /* Dispatch by op code */

			dplane_ctx_fini(&ctx);
			ctx = dplane_ctx_dequeue(&ctxlist);
		}

		/*
		 * If the dplane still has results queued, yield back to the
		 * event loop instead of draining everything in this one call.
		 * Re-arm rib_process_dplane_results below to serve other events.
		 */
		if (work_left_to_do)
			break;

	} while (1);

#ifdef HAVE_SCRIPTING
	if (fs)
		frrscript_delete(fs);
#endif

	meta_queue_resume();
	dplane_results_taken();

	if (work_left_to_do)
		dplane_results_event_add();
}

/*
 * Results are returned from the dataplane subsystem, in the context of
 * the dataplane pthread. We enqueue the results here for processing by
 * the main thread later.
 */
static int rib_dplane_results(struct dplane_ctx_list_head *ctxlist)
{
	/* Take lock controlling queue of results */
	frr_with_mutex (&dplane_mutex) {
		uint32_t q_count, q_high;

		/* Enqueue context blocks */
		dplane_ctx_list_append(&rib_dplane_q, ctxlist);
		q_count = dplane_ctx_queue_count(&rib_dplane_q);
		q_high = atomic_load_explicit(&rib_dplane_q_max, memory_order_relaxed);
		if (q_count > q_high)
			atomic_store_explicit(&rib_dplane_q_max, q_count, memory_order_relaxed);
	}

	/* Ensure event is signalled to zebra main pthread */
	dplane_results_event_add();

	return 0;
}

uint32_t zebra_rib_dplane_results_count(void)
{
	uint32_t count;

	frr_with_mutex (&dplane_mutex) {
		count = dplane_ctx_queue_count(&rib_dplane_q);
	}

	return count;
}

uint32_t zebra_rib_dplane_results_max(void)
{
	return atomic_load_explicit(&rib_dplane_q_max, memory_order_relaxed);
}

/*
 * Ensure there are no empty slots in the route_info array.
 * Every route type in zebra should be present there.
 */
static void check_route_info(void)
{
	int len = array_size(route_info);

	/*
	 * ZEBRA_ROUTE_SYSTEM is special cased since
	 * its key is 0 anyway.
	 *
	 * ZEBRA_ROUTE_ALL is also ignored.
	 */
	for (int i = 0; i < len; i++) {
		assert(route_info[i].key >= ZEBRA_ROUTE_SYSTEM &&
		       route_info[i].key < ZEBRA_ROUTE_MAX);
		assert(route_info[i].meta_q_map < MQ_SIZE);
	}
}

/* Routing information base initialize. */
void zebra_rib_init(void)
{
	check_route_info();

	rib_queue_init();

	/* Init dataplane, and register for results */
	pthread_mutex_init(&dplane_mutex, NULL);
	dplane_ctx_q_init(&rib_dplane_q);
	zebra_dplane_init(rib_dplane_results);
}

void zebra_rib_terminate(void)
{
	struct zebra_dplane_ctx *ctx;

	event_cancel(&t_dplane);

	ctx = dplane_ctx_dequeue(&rib_dplane_q);
	while (ctx) {
		dplane_ctx_fini(&ctx);

		ctx = dplane_ctx_dequeue(&rib_dplane_q);
	}
}

/*
 * vrf_id_get_next
 *
 * Get the first vrf id that is greater than the given vrf id if any.
 *
 * Returns true if a vrf id was found, false otherwise.
 */
static inline int vrf_id_get_next(vrf_id_t vrf_id, vrf_id_t *next_id_p)
{
	struct vrf *vrf;

	vrf = vrf_lookup_by_id(vrf_id);
	if (vrf) {
		vrf = RB_NEXT(vrf_id_head, vrf);
		if (vrf) {
			*next_id_p = vrf->vrf_id;
			return 1;
		}
	}

	return 0;
}

/*
 * rib_tables_iter_next
 *
 * Returns the next table in the iteration.
 */
struct route_table *rib_tables_iter_next(rib_tables_iter_t *iter)
{
	struct route_table *table;

	/*
	 * Array that helps us go over all AFI/SAFI combinations via one
	 * index.
	 */
	static const struct {
		afi_t afi;
		safi_t safi;
	} afi_safis[] = {
		{AFI_IP, SAFI_UNICAST},		{AFI_IP, SAFI_MULTICAST},
		{AFI_IP, SAFI_LABELED_UNICAST}, {AFI_IP6, SAFI_UNICAST},
		{AFI_IP6, SAFI_MULTICAST},      {AFI_IP6, SAFI_LABELED_UNICAST},
	};

	table = NULL;

	switch (iter->state) {

	case RIB_TABLES_ITER_S_INIT:
		iter->vrf_id = VRF_DEFAULT;
		iter->afi_safi_ix = -1;

		fallthrough;

	case RIB_TABLES_ITER_S_ITERATING:
		iter->afi_safi_ix++;
		while (1) {

			while (iter->afi_safi_ix
			       < (int)array_size(afi_safis)) {
				table = zebra_vrf_table(
					afi_safis[iter->afi_safi_ix].afi,
					afi_safis[iter->afi_safi_ix].safi,
					iter->vrf_id);
				if (table)
					break;

				iter->afi_safi_ix++;
			}

			/*
			 * Found another table in this vrf.
			 */
			if (table)
				break;

			/*
			 * Done with all tables in the current vrf, go to the
			 * next
			 * one.
			 */
			if (!vrf_id_get_next(iter->vrf_id, &iter->vrf_id))
				break;

			iter->afi_safi_ix = 0;
		}

		break;

	case RIB_TABLES_ITER_S_DONE:
		return NULL;
	}

	if (table)
		iter->state = RIB_TABLES_ITER_S_ITERATING;
	else
		iter->state = RIB_TABLES_ITER_S_DONE;

	return table;
}
