// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The record of zebra's EVPN messages and the model of the bgpd that reads
 * them, see test_zebra_evpn_bgpd.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <net/if.h>
#include <linux/if.h>

#include "lib/darr.h"
#include "lib/frrevent.h"
#include "lib/ipaddr.h"
#include "lib/prefix.h"
#include "lib/printfrr.h"
#include "lib/stream.h"
#include "lib/zclient.h"

#include "zebra/interface.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_evpn_way.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_evpn_bgpd.h"

/* a VRF bgpd was told */
struct known_vrf {
	vrf_id_t vrf_id;
	char name[VRF_NAMSIZ];
};

struct cached_prefix {
	struct prefix p;
	/* the bridge domain that has it */
	vni_t vni;
	/* sent since the last full replay was asked */
	bool seen;
};

/* A tenant: its BGP instance, its IP-VRF, either may be missing */
struct tenant {
	char name[VRF_NAMSIZ];
	bool instance;
	/* the VRF the instance is linked to, VRF_UNKNOWN for none */
	vrf_id_t vrf_id;
	/* the instance's published L3VNI, 0 for none, and its cache (darr) */
	vni_t published;
	struct cached_prefix *prefixes;
	/* the IP-VRF's declared L3VNI, 0 for no IP-VRF */
	vni_t l3vni;
	/* the L3VNI zebra bound it to, 0 for none */
	vni_t bound;
	/* the full replay left its binding out */
	bool absent;
};

struct cached_host {
	char text[96];
	/* told on a stale binding, no VNI_ADD since */
	bool early;
	/* told since the last full replay was asked */
	bool seen;
};

/* A bridge domain's VNI that zebra bound */
struct bound_bd {
	vni_t vni;
	vrf_id_t tenant;
	bool stale;
	struct cached_host *hosts; /* darr */
};

static struct {
	const struct zserv *session;
	bool evpn_on;
	char underlay[VRF_NAMSIZ];
	struct known_vrf *vrfs; /* darr */
	struct tenant *tenants; /* darr */
	struct bound_bd *bds;	/* darr */
	/* the full replay asked last and not answered, 0 for none */
	uint32_t replay;
	/* the SYNC due for the replay taken last, and the one sent, 0 for none */
	bool sync_due;
	uint32_t sync;
	uint32_t last_id;
	/* the requests for one instance that did not end (darr) */
	struct asked {
		uint32_t id;
		struct zapi_evpn_name name;
	} *asked;
} bgpd;

static struct sent *sent; /* darr */
void (*sent_hook)(const struct sent *m);
/* the prefixes held per VRF id and bridge domain, whoever listens */
static struct {
	vrf_id_t vrf_id;
	vni_t vni;
	char text[PREFIX_STRLEN];
} *on_wire; /* darr */

static struct known_vrf *vrf_of_id(vrf_id_t vrf_id)
{
	struct known_vrf *v;

	darr_foreach_p (bgpd.vrfs, v)
		if (v->vrf_id == vrf_id)
			return v;
	return NULL;
}

static struct known_vrf *vrf_of_name(const char *name)
{
	struct known_vrf *v;

	darr_foreach_p (bgpd.vrfs, v)
		if (strmatch(v->name, name))
			return v;
	return NULL;
}

static struct tenant *tenant_of(const char *name)
{
	struct tenant *t;

	darr_foreach_p (bgpd.tenants, t)
		if (strmatch(t->name, name))
			return t;
	return NULL;
}

static struct tenant *tenant_get(const char *name)
{
	struct tenant *t = tenant_of(name);

	if (t)
		return t;
	t = darr_append(bgpd.tenants);
	memset(t, 0, sizeof(*t));
	strlcpy(t->name, name, sizeof(t->name));
	t->vrf_id = VRF_UNKNOWN;
	return t;
}

/* The tenant whose instance is linked to the VRF of the id: a prefix is taken by it alone. */
static struct tenant *instance_of(vrf_id_t vrf_id)
{
	struct tenant *t;

	darr_foreach_p (bgpd.tenants, t)
		if (t->instance && t->vrf_id == vrf_id)
			return t;
	return NULL;
}

static void publish(struct tenant *t)
{
	if (t->instance && t->vrf_id != VRF_UNKNOWN && t->bound && t->bound == t->l3vni)
		t->published = t->bound;
}

static void got_vrf_add(vrf_id_t vrf_id, const char *name)
{
	struct known_vrf *v = vrf_of_name(name);
	struct tenant *t;

	/* the name is known under another id: refused */
	if (v && v->vrf_id != vrf_id)
		return;
	if (!v) {
		v = vrf_of_id(vrf_id);
		/* the VRF of the id takes the name, its instance stays linked */
		if (!v)
			v = darr_append(bgpd.vrfs);
		v->vrf_id = vrf_id;
		strlcpy(v->name, name, sizeof(v->name));
	}
	t = tenant_of(name);
	if (t && t->instance && !instance_of(vrf_id))
		t->vrf_id = vrf_id;
}

static void got_vrf_delete(vrf_id_t vrf_id)
{
	struct known_vrf *v = vrf_of_id(vrf_id);
	struct tenant *t = instance_of(vrf_id);

	if (t) {
		t->vrf_id = VRF_UNKNOWN;
		t->published = 0;
		t->bound = 0;
		darr_free(t->prefixes);
	}
	if (v)
		darr_remove(bgpd.vrfs, v - bgpd.vrfs);
}

static void got_l3vni_add(vrf_id_t vrf_id, vni_t vni)
{
	struct known_vrf *v = vrf_of_id(vrf_id);
	struct tenant *t = v ? tenant_of(v->name) : NULL;

	/* by the name bgpd has for the id */
	if (!t || !bgpd.evpn_on || !t->l3vni || t->l3vni != vni)
		return;
	t->bound = vni;
	t->absent = false;
	publish(t);
}

static void got_l3vni_del(vrf_id_t vrf_id, vni_t vni)
{
	struct known_vrf *v = vrf_of_id(vrf_id);
	struct tenant *instance = instance_of(vrf_id);
	struct tenant *t = instance ? instance : v ? tenant_of(v->name) : NULL;

	if (!t)
		return;
	if (t->bound == vni)
		t->bound = 0;
	if (instance && instance->published == vni)
		instance->published = 0;
}

static void got_prefix(vrf_id_t vrf_id, vni_t vni, const struct prefix *p, bool add)
{
	struct tenant *t = instance_of(vrf_id);
	struct cached_prefix *c, *found = NULL;

	if (!t)
		return;
	darr_foreach_p (t->prefixes, c)
		if (c->vni == vni && prefix_same(&c->p, p))
			found = c;
	if (!add) {
		if (found)
			darr_remove(t->prefixes, found - t->prefixes);
		return;
	}
	if (!found) {
		found = darr_append(t->prefixes);
		found->p = *p;
		found->vni = vni;
	}
	found->seen = true;
}

static struct bound_bd *bd_of(vni_t vni)
{
	struct bound_bd *bd;

	darr_foreach_p (bgpd.bds, bd)
		if (bd->vni == vni)
			return bd;
	return NULL;
}

static struct bound_bd *bd_add(vni_t vni, vrf_id_t tenant)
{
	struct bound_bd *bd = darr_append(bgpd.bds);

	*bd = (struct bound_bd){ .vni = vni, .tenant = tenant };
	return bd;
}

static void bd_end(struct bound_bd *bd)
{
	darr_free(bd->hosts);
	darr_remove(bgpd.bds, bd - bgpd.bds);
}

static void got_vni_add(vni_t vni, vrf_id_t tenant)
{
	struct bound_bd *bd = bd_of(vni);
	struct cached_host *h;

	if (bd && bd->stale && bd->tenant != tenant) {
		bd_end(bd);
		bd = NULL;
	}
	if (!bd)
		bd = bd_add(vni, tenant);
	bd->tenant = tenant;
	bd->stale = false;
	darr_foreach_p (bd->hosts, h)
		h->early = false;
}

static void got_vni_del(vni_t vni)
{
	struct bound_bd *bd = bd_of(vni);

	if (bd)
		bd_end(bd);
}

/* The length of a host's MAC and address, without its flags */
static size_t host_len(const char *host)
{
	const char *sticky = strstr(host, " sticky"), *proxy = strstr(host, " proxy");

	return sticky ? (size_t)(sticky - host) : proxy ? (size_t)(proxy - host) : strlen(host);
}

static void got_host(vni_t vni, const char *host, bool add)
{
	struct bound_bd *bd = bd_of(vni);
	struct cached_host *h, *found = NULL;
	size_t len = host_len(host);

	if (!bd)
		return;
	darr_foreach_p (bd->hosts, h)
		if (host_len(h->text) == len && !strncmp(h->text, host, len))
			found = h;
	if (!add) {
		if (found)
			darr_remove(bd->hosts, found - bd->hosts);
		return;
	}
	if (!found)
		found = darr_append(bd->hosts);
	strlcpy(found->text, host, sizeof(found->text));
	found->early = bd->stale;
	found->seen = true;
}

/* The DONE of a full replay: only the one asked last, of the underlay as bgpd knows it, counts. */
static void got_done_all(vrf_id_t vrf_id, bool ready, uint32_t id)
{
	struct known_vrf *underlay = vrf_of_name(bgpd.underlay);
	struct tenant *t;

	if (!bgpd.evpn_on || !underlay || underlay->vrf_id != vrf_id || !ready || !id ||
	    id != bgpd.replay)
		return;
	bgpd.replay = 0;
	bgpd.sync_due = true;
	darr_foreach_p (bgpd.tenants, t)
		t->absent = t->l3vni && !t->bound;
}

/* The echo of the SYNC sent last sweeps what the replay left out. */
static void got_sync(uint32_t id)
{
	struct bound_bd *bd;
	struct tenant *t;
	unsigned int i, j;

	if (!id || id != bgpd.sync)
		return;
	bgpd.sync = 0;
	for (i = darr_len(bgpd.bds); i > 0; i--) {
		bd = &bgpd.bds[i - 1];
		if (bd->stale) {
			bd_end(bd);
			continue;
		}
		for (j = darr_len(bd->hosts); j > 0; j--)
			if (!bd->hosts[j - 1].seen)
				darr_remove(bd->hosts, j - 1);
	}
	darr_foreach_p (bgpd.tenants, t) {
		if (t->published && t->published != t->bound)
			t->published = 0;
		for (i = darr_len(t->prefixes); i > 0; i--)
			if (!t->prefixes[i - 1].seen)
				darr_remove(t->prefixes, i - 1);
	}
}

static void wire_prefix(vrf_id_t vrf_id, vni_t vni, const char *text, bool add)
{
	unsigned int i;

	for (i = 0; i < darr_len(on_wire); i++)
		if (on_wire[i].vrf_id == vrf_id && on_wire[i].vni == vni &&
		    strmatch(on_wire[i].text, text))
			break;
	if (add && i == darr_len(on_wire)) {
		darr_append(on_wire);
		on_wire[i].vrf_id = vrf_id;
		on_wire[i].vni = vni;
		strlcpy(on_wire[i].text, text, sizeof(on_wire[i].text));
	} else if (!add && i < darr_len(on_wire)) {
		darr_remove(on_wire, i);
	}
}

/* zebra's applied inventory: its instance of kind with vni, NULL for none */
static const struct zevpn_inst_entry *inventory_of(enum zapi_evpn_kind kind, vni_t vni)
{
	const struct zevpn_inst_entry *inventory, *e;
	bool transport;

	inventory = zevpn_inventory_applied(&transport);
	darr_foreach_p (inventory, e)
		if (e->vni == vni && (e->key.kind == ZEVPN_INST_L3) == (kind == ZAPI_EVPN_L3))
			return e;
	return NULL;
}

/* The name of an entry, put together here part by part and not by zebra. */
static struct zapi_evpn_name name_of(const struct zevpn_inst_entry *e)
{
	struct zapi_evpn_name name = { .wire = { .encap = EVPN_ENCAP_VXLAN, .vni = e->vni } };

	name.kind = e->key.kind == ZEVPN_INST_L3 ? ZAPI_EVPN_L3 : ZAPI_EVPN_L2;
	strlcpy(name.domain, e->key.domain, sizeof(name.domain));
	strlcpy(name.entry, e->key.entry, sizeof(name.entry));
	strlcpy(name.tenant, e->tenant, sizeof(name.tenant));
	return name;
}

/* the instances zebra added and did not delete, by the name of the add (darr) */
static struct zapi_evpn_name *added;

static struct zapi_evpn_name *added_of(enum zapi_evpn_kind kind, vni_t vni)
{
	struct zapi_evpn_name *name;

	darr_foreach_p (added, name)
		if (name->kind == kind && name->wire.vni == vni)
			return name;
	return NULL;
}

/*
 * The name a message about an instance goes on with. An add has the one of
 * the inventory, what follows until the delete has the one of the add: a
 * message with another name is of no instance, or of another one, and ends
 * the program.
 */
static void name_read(struct stream *msg, struct sent *m, enum zapi_evpn_kind kind)
{
	bool add = m->command == ZEBRA_VNI_ADD || m->command == ZEBRA_L3VNI_ADD;
	bool del = m->command == ZEBRA_VNI_DEL || m->command == ZEBRA_L3VNI_DEL;
	const struct zevpn_inst_entry *e;
	struct zapi_evpn_name name, *before;
	char text[ZAPI_EVPN_NAME_STRLEN];
	bool right = true;

	if (!zapi_evpn_name_decode(msg, &name) || name.kind != kind) {
		printf("a message of command %u without the name of its instance\n", m->command);
		exit(1);
	}
	m->vni = name.wire.vni;
	before = added_of(kind, m->vni);
	if (add) {
		e = inventory_of(kind, m->vni);
		if (e) {
			struct zapi_evpn_name due = name_of(e);

			right = zapi_evpn_name_same(&name, &due);
		}
		if (!before)
			before = darr_append(added);
		*before = name;
	} else if (before) {
		right = zapi_evpn_name_same(&name, before);
		if (del)
			darr_remove(added, before - added);
	}
	if (right)
		return;
	printf("a message of command %u with the wrong name: %s\n", m->command,
	       zapi_evpn_name_str(&name, text, sizeof(text)));
	exit(1);
}

/* The request id ends, once: whether it was one for the instance name */
static bool asked_ends(uint32_t id, const struct zapi_evpn_name *name)
{
	bool same;

	for (unsigned int i = 0; i < darr_len(bgpd.asked); i++) {
		if (bgpd.asked[i].id != id)
			continue;
		same = zapi_evpn_name_same(name, &bgpd.asked[i].name);
		darr_remove(bgpd.asked, i);
		return same;
	}
	return false;
}

/* The body of a MACIP_ADD (add) or MACIP_DEL */
static void host_text(struct stream *msg, struct sent *m, bool add)
{
	struct ipaddr ip = {};
	struct ethaddr mac;
	uint32_t len;
	uint8_t flags = 0;

	name_read(msg, m, ZAPI_EVPN_L2);
	STREAM_GET(&mac, msg, sizeof(mac));
	STREAM_GETL(msg, len);
	if (len) {
		ip.ipa_type = len == IPV4_MAX_BYTELEN ? IPADDR_V4 : IPADDR_V6;
		STREAM_GET(&ip.ip.addr, msg, len);
	}
	if (add) {
		STREAM_GETC(msg, flags);
		STREAM_FORWARD_GETP(msg, sizeof(uint32_t) + sizeof(esi_t));
		STREAM_GETC(msg, m->arp_nd);
	}
	snprintfrr(m->host, sizeof(m->host), "%pEA", &mac);
	if (len)
		snprintfrr(m->host + strlen(m->host), sizeof(m->host) - strlen(m->host), " %pIA",
			   &ip);
	if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY))
		strlcat(m->host, " sticky", sizeof(m->host));
	if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT))
		strlcat(m->host, " proxy", sizeof(m->host));
	return;
stream_failure:
	printf("cannot read a host\n");
	exit(1);
}

/* The body of a VNI_ADD */
/* "none" for a VXLAN device without a local address */
static const char *source_text(const struct ipaddr *source, char *buf, size_t size)
{
	snprintfrr(buf, size, "%pIA", source);
	return IS_IPADDR_NONE(source) ? "none" : buf;
}

static void vni_add_text(struct stream *msg, struct sent *m, vrf_id_t *tenant_id)
{
	struct zapi_evpn_l2_said said;
	char vtep[INET6_ADDRSTRLEN];
	struct zapi_evpn_name *name;

	name_read(msg, m, ZAPI_EVPN_L2);
	name = added_of(ZAPI_EVPN_L2, m->vni);
	if (!name || !zapi_evpn_l2_said_decode(msg, name, &said))
		return;
	snprintfrr(m->text, sizeof(m->text),
		   "VNI_ADD vrf %u vni %u ip %s group %pI4 tenant %s svi %s", m->vrf_id, m->vni,
		   source_text(&said.source, vtep, sizeof(vtep)), &said.group,
		   said.linux_vrf[0] ? said.linux_vrf : "-", zapi_evpn_svi_text(said.svi));
	*tenant_id = said.svi == ZAPI_EVPN_SVI_ROUTED ? vrf_lookup_by_name(said.linux_vrf)->vrf_id
						      : VRF_DEFAULT;
}

/* The body of an L3VNI_ADD */
static void l3vni_add_text(struct stream *msg, struct sent *m)
{
	struct zapi_evpn_l3_said said;
	char vtep[INET6_ADDRSTRLEN];

	name_read(msg, m, ZAPI_EVPN_L3);
	if (!zapi_evpn_l3_said_decode(msg, &said))
		return;
	snprintfrr(m->text, sizeof(m->text), "L3VNI_ADD vrf %u vni %u rmac %pEA ip %s vrr %pEA%s",
		   m->vrf_id, m->vni, &said.own, source_text(&said.source, vtep, sizeof(vtep)),
		   zapi_evpn_l3_said_rmac(&said), said.has_shared ? " anycast" : "");
}

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	bool heard = client == bgpd.session;
	struct sent *m = darr_append(sent);
	char name[VRF_NAMSIZ], text[PREFIX_STRLEN];
	struct zapi_evpn_replay_done done;
	struct zapi_evpn_name about;
	bool all;
	vrf_id_t tenant = VRF_UNKNOWN;
	struct vrf_data data;
	struct zmsghdr hdr;
	struct prefix p;
	uint32_t id;
	bool add;

	memset(m, 0, sizeof(*m));
	stream_set_getp(msg, 0);
	zapi_parse_header(msg, &hdr);
	m->to = client;
	m->command = hdr.command;
	m->vrf_id = hdr.vrf_id;
	m->whole = hdr.length == stream_get_endp(msg);
	switch (hdr.command) {
	case ZEBRA_VRF_ADD:
		STREAM_GET(&data, msg, sizeof(data));
		STREAM_GET(name, msg, VRF_NAMSIZ);
		snprintfrr(m->text, sizeof(m->text), "VRF_ADD vrf %u %s", hdr.vrf_id, name);
		if (heard)
			got_vrf_add(hdr.vrf_id, name);
		break;
	case ZEBRA_VRF_DELETE:
		snprintfrr(m->text, sizeof(m->text), "VRF_DELETE vrf %u", hdr.vrf_id);
		if (heard)
			got_vrf_delete(hdr.vrf_id);
		break;
	case ZEBRA_VNI_ADD:
		vni_add_text(msg, m, &tenant);
		if (heard)
			got_vni_add(m->vni, tenant);
		break;
	case ZEBRA_VNI_DEL:
		name_read(msg, m, ZAPI_EVPN_L2);
		snprintfrr(m->text, sizeof(m->text), "VNI_DEL vrf %u vni %u", hdr.vrf_id, m->vni);
		if (heard)
			got_vni_del(m->vni);
		break;
	case ZEBRA_MACIP_ADD:
	case ZEBRA_MACIP_DEL:
		host_text(msg, m, hdr.command == ZEBRA_MACIP_ADD);
		if (heard)
			got_host(m->vni, m->host, hdr.command == ZEBRA_MACIP_ADD);
		break;
	case ZEBRA_L3VNI_ADD:
		l3vni_add_text(msg, m);
		if (heard)
			got_l3vni_add(hdr.vrf_id, m->vni);
		break;
	case ZEBRA_L3VNI_DEL:
		name_read(msg, m, ZAPI_EVPN_L3);
		snprintfrr(m->text, sizeof(m->text), "L3VNI_DEL vrf %u vni %u", hdr.vrf_id, m->vni);
		if (heard)
			got_l3vni_del(hdr.vrf_id, m->vni);
		break;
	case ZEBRA_IP_PREFIX_ROUTE_ADD:
	case ZEBRA_IP_PREFIX_ROUTE_DEL:
		add = hdr.command == ZEBRA_IP_PREFIX_ROUTE_ADD;
		name_read(msg, m, ZAPI_EVPN_L2);
		STREAM_GET(&p, msg, sizeof(p));
		prefix2str(&p, text, sizeof(text));
		snprintfrr(m->text, sizeof(m->text), "PREFIX_%s vrf %u %s", add ? "ADD" : "DEL",
			   hdr.vrf_id, text);
		wire_prefix(hdr.vrf_id, m->vni, text, add);
		if (heard)
			got_prefix(hdr.vrf_id, m->vni, &p, add);
		break;
	case ZEBRA_LOCAL_ES_EVI_ADD:
	case ZEBRA_LOCAL_ES_EVI_DEL:
		stream_forward_getp(msg, sizeof(esi_t));
		name_read(msg, m, ZAPI_EVPN_L2);
		break;
	case ZEBRA_EVPN_IRB_HOLD:
		name_read(msg, m, ZAPI_EVPN_L2);
		break;
	case ZEBRA_EVPN_REPLAY_DONE:
		if (!zapi_evpn_replay_done_decode(msg, &done)) {
			printf("cannot read the end of a replay\n");
			exit(1);
		}
		about = done.request.name;
		all = done.request.scope == ZAPI_EVPN_REPLAY_ALL;
		m->vni = about.wire.vni;
		snprintfrr(m->text, sizeof(m->text), "DONE vrf %u %s vni %u%s%s%s", hdr.vrf_id,
			   all				? "all"
			   : about.kind == ZAPI_EVPN_L3 ? "ip-vrf"
							: "l2vni",
			   m->vni, done.complete ? "" : " incomplete",
			   done.ready ? "" : " not ready", done.request.id ? "" : " unasked");
		if (!all && !asked_ends(done.request.id, &about)) {
			printf("the end of a replay has another name than its request\n");
			exit(1);
		}
		if (heard && all)
			got_done_all(hdr.vrf_id, done.ready, done.request.id);
		break;
	case ZEBRA_EVPN_REPLAY_SYNC:
		STREAM_GETL(msg, id);
		snprintfrr(m->text, sizeof(m->text), "SYNC vrf %u", hdr.vrf_id);
		if (heard)
			got_sync(id);
		break;
	}
	if (sent_hook)
		sent_hook(m);
	stream_free(msg);
	return 0;

stream_failure:
	printf("cannot read a message of command %u\n", hdr.command);
	exit(1);
}

/* the full replay's reads that are out: their kind and number (darr) */
static struct kernel_read {
	enum dplane_op_e op;
	uint32_t read;
	/* of one VNI's hosts: the device they are asked from */
	ifindex_t ifindex;
	/* of a bridge: the number of the read */
	uint32_t number;
} *reads, *host_reads, read_now;

static enum zebra_dplane_result read_asked(enum dplane_op_e op, uint32_t read)
{
	*darr_append(reads) = (struct kernel_read){ .op = op, .read = read };
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_fdb_read(struct zebra_ns *zns, uint32_t read)
{
	return read_asked(DPLANE_OP_FDB_READ, read);
}

enum zebra_dplane_result __wrap_dplane_neigh_read(struct zebra_ns *zns, uint32_t read)
{
	return read_asked(DPLANE_OP_NEIGH_READ, read);
}

uint32_t __wrap_dplane_ctx_get_evpn_replay_read(const struct zebra_dplane_ctx *ctx)
{
	return read_now.read;
}

static void reads_end(enum dplane_op_e failing)
{
	struct zebra_dplane_ctx *ctx;

	while (darr_len(reads)) {
		read_now = reads[0];
		darr_remove(reads, 0);
		ctx = dplane_ctx_alloc();
		dplane_ctx_set_op(ctx, read_now.op);
		dplane_ctx_set_status(ctx, read_now.op == failing ? ZEBRA_DPLANE_REQUEST_FAILURE
								  : ZEBRA_DPLANE_REQUEST_SUCCESS);
		zebra_vxlan_evpn_replay_read_done(ctx);
		dplane_ctx_fini(&ctx);
	}
}

void kernel_reads_end(void)
{
	reads_end(DPLANE_OP_NONE);
}

void kernel_reads_end_failing(enum dplane_op_e op)
{
	reads_end(op);
}

unsigned int kernel_reads_out(void)
{
	return darr_len(reads);
}

static enum zebra_dplane_result host_read_asked(enum dplane_op_e op, const struct interface *ifp)
{
	*darr_append(host_reads) = (struct kernel_read){ .op = op, .ifindex = ifp->ifindex };
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_fdb_read_for_bridge(struct zebra_ns *zns,
							   const struct interface *br_ifp,
							   const struct zebra_vlan_set *vlans,
							   uint32_t number)
{
	enum zebra_dplane_result result = host_read_asked(DPLANE_OP_FDB_READ, br_ifp);

	darr_last(host_reads)->number = number;
	return result;
}

enum zebra_dplane_result __wrap_dplane_neigh_read_for_vlan(struct zebra_ns *zns,
							   const struct interface *vlan_ifp)
{
	return host_read_asked(DPLANE_OP_NEIGH_READ, vlan_ifp);
}

ifindex_t __wrap_dplane_ctx_get_macfdb_read_ifindex(const struct zebra_dplane_ctx *ctx)
{
	return read_now.ifindex;
}

uint32_t __wrap_dplane_ctx_get_macfdb_read_number(const struct zebra_dplane_ctx *ctx)
{
	return read_now.number;
}

ifindex_t __wrap_dplane_ctx_get_neigh_read_ifindex(const struct zebra_dplane_ctx *ctx)
{
	return read_now.ifindex;
}

unsigned int bridge_reads_out(void)
{
	const struct kernel_read *r;
	unsigned int n = 0;

	darr_foreach_p (host_reads, r)
		n += r->op == DPLANE_OP_FDB_READ;
	return n;
}

unsigned int host_reads_end(int err)
{
	const struct kernel_read *r;
	struct zebra_dplane_ctx *ctx;
	unsigned int n;

	/* the read of a bridge goes out behind the change that asks for it */
	zebra_settle();
	n = darr_len(host_reads);

	darr_foreach_p (host_reads, r) {
		read_now = *r;
		ctx = dplane_ctx_alloc();
		dplane_ctx_set_op(ctx, r->op);
		dplane_ctx_set_status(ctx, err ? ZEBRA_DPLANE_REQUEST_FAILURE
					       : ZEBRA_DPLANE_REQUEST_SUCCESS);
		dplane_ctx_set_errno(ctx, err);
		zebra_vxlan_evpn_replay_read_done(ctx);
		dplane_ctx_fini(&ctx);
	}
	darr_reset(host_reads);
	return n;
}

static unsigned int nr_svd_notices;

void __wrap_zebra_rib_queue_evpn_look(vrf_id_t tenant, unsigned int work)
{
	/* what a single VXLAN device lends concerns the routes of all tenants */
	if (CHECK_FLAG(work, EVPN_LOOK_ALL))
		nr_svd_notices++;
	__real_zebra_rib_queue_evpn_look(tenant, work);
}

unsigned int svd_notices(void)
{
	return nr_svd_notices;
}

/* The next message has the link of the VXLAN device in another namespace */
static bool link_goes_away;

/* by the index of the device (darr) */
static struct link_source {
	ifindex_t ifindex;
	struct ipaddr source;
} *link_sources;

static struct ipaddr link_source_of(const struct interface *vx)
{
	const struct link_source *s;

	darr_foreach_p (link_sources, s)
		if (s->ifindex == vx->ifindex)
			return s->source;
	return (struct ipaddr){};
}

void link_source_set(const struct interface *vx, const char *source)
{
	struct link_source now = { .ifindex = vx->ifindex }, *s;

	SET_IPADDR_V4(&now.source);
	assert(inet_pton(AF_INET, source, &now.source.ipaddr_v4) == 1);
	darr_foreach_p (link_sources, s)
		if (s->ifindex == vx->ifindex) {
			*s = now;
			return;
		}
	*darr_append(link_sources) = now;
}

static void link_intake(const struct interface *vx, enum dplane_op_e op, ifindex_t in)
{
	const struct zebra_if *zif = vx->info;
	struct zebra_l2info_vxlan vxlan = { .vni_info = zif->l2info.vxl.vni_info,
					    .vtep_ip = link_source_of(vx) };
	struct zebra_l2info_vxlan *vxl = &vxlan;
	bool single = vxl->vni_info.iftype == ZEBRA_VXLAN_IF_SVD;
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	struct zevpn_link_facts f = {
		.vxlan_mode = single ? ZEVPN_VXLAN_MODE_SINGLE : ZEVPN_VXLAN_MODE_PER_VNI,
		.vni_fact = single ? ZEVPN_FACT_NONE : ZEVPN_FACT_VALUE,
		.source_fact = IS_IPADDR_NONE(&vxl->vtep_ip) ? ZEVPN_FACT_NONE : ZEVPN_FACT_VALUE,
		.source = vxl->vtep_ip,
		.udp_port_fact = ZEVPN_FACT_VALUE,
		.udp_port = 4789,
		.remote_fact = ZEVPN_FACT_NONE,
	};

	if (!single) {
		f.vni = vxl->vni_info.vni.vni;
		f.remote = vxl->vni_info.vni.mcast_grp;
		if (f.remote.s_addr != INADDR_ANY)
			f.remote_fact = ZEVPN_FACT_VALUE;
	}
	dplane_ctx_set_op(ctx, op);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, vx->name);
	dplane_ctx_set_ifindex(ctx, vx->ifindex);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_zif_type(ctx, ZEBRA_IF_VXLAN);
	dplane_ctx_set_ifp_zif_slave_type(ctx, in ? ZEBRA_IF_SLAVE_BRIDGE : ZEBRA_IF_SLAVE_NONE);
	dplane_ctx_set_ifp_master_ifindex(ctx, in);
	dplane_ctx_set_ifp_vxlan_info(ctx, vxl);
	dplane_ctx_set_ifp_link_facts(ctx, &f);
	/* once it was told to be away it stays there */
	dplane_ctx_set_ifp_link_other_ns(ctx, link_goes_away || zevpn_dev_link_is_away(vx));
	zevpn_dev_intake(ctx);
	dplane_ctx_fini(&ctx);
}

void link_told_in(const struct interface *vx, ifindex_t in)
{
	link_intake(vx, DPLANE_OP_INTF_INSTALL, in);
}

void link_told(const struct interface *vx)
{
	link_told_in(vx, ((const struct zebra_if *)vx->info)->brslave_info.bridge_ifindex);
}

void link_told_away(const struct interface *vx)
{
	link_goes_away = true;
	link_told(vx);
	link_goes_away = false;
}

void link_gone(const struct interface *vx)
{
	link_intake(vx, DPLANE_OP_INTF_DELETE, 0);
}

void link_record(const char *name, ifindex_t ifindex, enum zebra_iftype kind, ifindex_t vrf)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, name ? DPLANE_OP_INTF_INSTALL : DPLANE_OP_INTF_DELETE);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, name ? name : "gone");
	dplane_ctx_set_ifindex(ctx, ifindex);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_zif_type(ctx, kind);
	dplane_ctx_set_ifp_zif_slave_type(ctx, vrf ? ZEBRA_IF_SLAVE_VRF : ZEBRA_IF_SLAVE_NONE);
	dplane_ctx_set_ifp_master_ifindex(ctx, vrf);
	zevpn_dev_intake(ctx);
	dplane_ctx_fini(&ctx);
}

void link_message(const struct link_says *says)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	uint8_t mac[ETH_ALEN] = { 0x02, 0, 0, 0, says->ifindex >> 8, says->ifindex };
	struct zebra_l2info_vxlan vxlan = {
		.vni_info.iftype = says->single ? ZEBRA_VXLAN_IF_SVD : ZEBRA_VXLAN_IF_VNI,
	};
	struct zebra_l2info_bridge bridge = { .bridge.vlan_aware = says->filters };
	struct zevpn_link_facts f = {
		.vxlan_mode = says->single ? ZEVPN_VXLAN_MODE_SINGLE : ZEVPN_VXLAN_MODE_PER_VNI,
		.vni_fact = says->single ? ZEVPN_FACT_NONE : ZEVPN_FACT_VALUE,
		.vni = says->single ? 0 : says->vni,
		.source_fact = says->source_unread ? ZEVPN_FACT_UNKNOWN
			       : says->source	   ? ZEVPN_FACT_VALUE
						   : ZEVPN_FACT_NONE,
		.udp_port_fact = ZEVPN_FACT_VALUE,
		.udp_port = 4789,
		.remote_fact = says->group ? ZEVPN_FACT_VALUE : ZEVPN_FACT_NONE,
	};

	if (says->mac)
		mac[ETH_ALEN - 1] = says->mac;
	if (!says->single)
		vxlan.vni_info.vni.vni = says->vni;
	if (says->source)
		assert(str2ipaddr(says->source, &vxlan.vtep_ip) == 0);
	if (says->group)
		assert(inet_pton(AF_INET, says->group, &vxlan.vni_info.vni.mcast_grp) == 1);
	f.source = vxlan.vtep_ip;
	f.remote = vxlan.vni_info.vni.mcast_grp;
	vxlan.ifindex_link = says->link;
	dplane_ctx_set_ifp_typed_link_read(ctx, says->link_read);
	dplane_ctx_set_ifp_link_other_ns(ctx, says->link_other_ns);

	dplane_ctx_set_op(ctx, says->gone ? DPLANE_OP_INTF_DELETE : DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, says->name);
	dplane_ctx_set_ifindex(ctx, says->ifindex);
	dplane_ctx_set_ifp_vrf_id(ctx, says->vrf_id);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_hw_addr(ctx, ETH_ALEN, mac);
	dplane_ctx_set_ifp_flags(ctx, says->down ? 0 : IFF_UP | IFF_RUNNING | IFF_LOWER_UP);
	dplane_ctx_set_ifp_change_flags(ctx, says->change);
	dplane_ctx_set_ifp_master_ifindex(ctx, says->in ? says->in : (ifindex_t)says->vrf_id);
	dplane_ctx_set_ifp_zif_slave_type(ctx, says->in	      ? ZEBRA_IF_SLAVE_BRIDGE
					       : says->vrf_id ? ZEBRA_IF_SLAVE_VRF
							      : ZEBRA_IF_SLAVE_NONE);
	dplane_ctx_set_ifp_bridge_ifindex(ctx, says->in);
	if (says->vni) {
		dplane_ctx_set_ifp_zif_type(ctx, ZEBRA_IF_VXLAN);
		dplane_ctx_set_ifp_vxlan_info(ctx, &vxlan);
		dplane_ctx_set_ifp_link_facts(ctx, &f);
	} else if (says->bond) {
		dplane_ctx_set_ifp_zif_type(ctx, ZEBRA_IF_BOND);
	} else {
		dplane_ctx_set_ifp_zif_type(ctx, ZEBRA_IF_BRIDGE);
		dplane_ctx_set_ifp_bridge_info(ctx, &bridge);
	}
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

static void settled(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

static struct blocked_vlan {
	ifindex_t port;
	vlanid_t vlan;
} *blocked_vlans;

__typeof__(zevpn_port_blocked) __wrap_zevpn_port_blocked;

bool __wrap_zevpn_port_blocked(ifindex_t port, vlanid_t vlan)
{
	const struct blocked_vlan *b;

	darr_foreach_p (blocked_vlans, b)
		if (b->port == port && b->vlan == vlan)
			return true;
	return false;
}

void vlans_told(const struct interface *port, vlanid_t first, vlanid_t last, uint8_t state)
{
	struct blocked_vlan *b;

	darr_foreach_p (blocked_vlans, b)
		if (b->port == port->ifindex && b->vlan >= first && b->vlan <= last)
			b->port = 0;
	for (vlanid_t vlan = first; state != ZEBRA_DPLANE_BR_STATE_FORWARDING && vlan <= last;
	     vlan++)
		*darr_append(blocked_vlans) = (struct blocked_vlan){ port->ifindex, vlan };
	zevpn_touched(port->ifindex);
	zevpn_look_due();
}

void zebra_settle(void)
{
	struct event event;
	bool done = false;

	event_add_timer_msec(zrouter.master, settled, &done, 5, NULL);
	while (!done && event_fetch(zrouter.master, &event))
		event_call(&event);
}

unsigned int sent_count(void)
{
	return darr_len(sent);
}

const struct sent *sent_at(unsigned int i)
{
	return i < darr_len(sent) ? &sent[i] : NULL;
}

void sent_text(unsigned int first, char *buf, size_t size)
{
	unsigned int i;

	buf[0] = '\0';
	for (i = first; i < darr_len(sent); i++)
		if (sent[i].text[0])
			snprintfrr(buf + strlen(buf), size - strlen(buf), "%s%s",
				   buf[0] ? "; " : "", sent[i].text);
}

struct zserv *bgpd_connect(void)
{
	static struct zserv sessions[16];
	static unsigned int n;
	struct zserv *client;
	struct bound_bd *bd;
	struct tenant *t;

	assert(n < array_size(sessions));
	client = &sessions[n++];
	client->proto = ZEBRA_ROUTE_BGP;
	client->sock = -1;
	client->ended = true;
	TAILQ_INIT(&client->gr_info_queue);
	zserv_client_connected(client);
	/* its hello: the session of a new bgpd, also while the one before is listed */
	zserv_client_identified(client);
	/* one that has asked for all, as each does at its start */
	client->evpn_replay_all_cnt = 1;
	bgpd.session = client;
	/* a binding is the word of the zebra session that gave it, what is published stays */
	darr_foreach_p (bgpd.tenants, t) {
		t->bound = 0;
		t->absent = false;
	}
	darr_foreach_p (bgpd.bds, bd)
		bd->stale = true;
	bgpd.replay = 0;
	/* the VRF inventory of the hello */
	zebra_vrf_update_all(client);
	return client;
}

void bgpd_disconnect(struct zserv *client)
{
	zserv_client_list_del(&zrouter.client_list, client);
	if (bgpd.session == client)
		bgpd.session = NULL;
}

/* bgpd has graceful restart in the EVPN VRF and says so, before anything of EVPN */
static void bgpd_gr_capable(struct zserv *client)
{
	struct zebra_vrf *underlay = zebra_vrf_get_evpn();
	struct stream *s = stream_new(64);

	stream_putl(s, ZEBRA_CLIENT_GR_CAPABILITIES);
	/* the stale time */
	stream_putl(s, 1000);
	stream_putl(s, underlay ? zvrf_id(underlay) : VRF_DEFAULT);
	zread_client_capabilities(client, NULL, s, NULL);
	stream_free(s);
	assert(client->gr_instance_count);
}

void bgpd_close(struct zserv *client, bool gr)
{
	unsigned long removed[ZEBRA_NKINDS];
	const struct hookent *he;

	if (gr)
		bgpd_gr_capable(client);
	/* zserv.c alone can call its hook by name */
	for (he = _hook_zserv_client_close.entries; he; he = he->next)
		((int (*)(struct zserv *))he->hookfn)(client);
	zebra_client_state_ends(client, removed);
	zebra_gr_client_final_shutdown(client);
	bgpd_disconnect(client);
}

void bgpd_evpn_set(const char *underlay)
{
	bgpd.evpn_on = underlay != NULL;
	strlcpy(bgpd.underlay, underlay ? underlay : "", sizeof(bgpd.underlay));
}

void bgpd_instance_set(const char *vrf, bool there)
{
	struct tenant *t = tenant_get(vrf);
	struct known_vrf *v = vrf_of_name(vrf);

	if (t->instance == there)
		return;
	t->instance = there;
	t->vrf_id = there && v ? v->vrf_id : VRF_UNKNOWN;
	t->published = 0;
	darr_free(t->prefixes);
	/* the binding kept for an instance that comes later */
	publish(t);
}

void bgpd_ipvrf_set(const char *vrf, vni_t l3vni)
{
	struct tenant *t = tenant_get(vrf);

	if (t->l3vni == l3vni)
		return;
	/* unpublished with its IP-VRF, the prefixes stay the instance's */
	t->l3vni = l3vni;
	t->bound = 0;
	t->published = 0;
	t->absent = false;
}

/* A request in zebra's hands: its handler reads the body from the stream. */
static void ask(const struct zapi_evpn_name *name, uint32_t id)
{
	struct zmsghdr hdr = { .command = ZEBRA_EVPN_REPLAY, .vrf_id = VRF_DEFAULT };
	struct zapi_evpn_replay request = { .scope = ZAPI_EVPN_REPLAY_ALL, .id = id };
	struct zserv *client = (struct zserv *)bgpd.session;
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE + ZAPI_EVPN_NAME_MAX);

	assert(client);
	if (name) {
		request.scope = ZAPI_EVPN_REPLAY_INSTANCE;
		request.name = *name;
		*darr_append(bgpd.asked) = (struct asked){ .id = id, .name = *name };
	}
	zapi_evpn_replay_encode(s, &request);
	zebra_vxlan_evpn_replay(client, &hdr, s, zebra_vrf_lookup_by_id(VRF_DEFAULT));
	stream_free(s);
}

void bgpd_ask_all(void)
{
	struct cached_prefix *c;
	struct cached_host *h;
	struct bound_bd *bd;
	struct tenant *t;

	darr_foreach_p (bgpd.tenants, t)
		darr_foreach_p (t->prefixes, c)
			c->seen = false;
	darr_foreach_p (bgpd.bds, bd)
		darr_foreach_p (bd->hosts, h)
			h->seen = false;
	/* the echo of the SYNC before sweeps nothing */
	bgpd.sync = 0;
	bgpd.sync_due = false;
	bgpd.replay = ++bgpd.last_id;
	ask(NULL, bgpd.replay);
}

void bgpd_ask_ipvrf(const char *vrf, vni_t vni)
{
	const struct zevpn_inst_entry *inventory, *e;
	struct zapi_evpn_name name;
	const char *domain = "none";
	bool transport;

	/* one domain, the vrf entry has the name of its Linux VRF */
	inventory = zevpn_inventory_applied(&transport);
	darr_foreach_p (inventory, e)
		domain = e->key.domain;
	zapi_evpn_name_l3(&name, domain, vrf, vni);
	ask(&name, ++bgpd.last_id);
}

void bgpd_ask_name(const struct zapi_evpn_name *name)
{
	ask(name, ++bgpd.last_id);
}

void bgpd_ask_l2vni(vni_t vni)
{
	bgpd_ask_l2(vni);
}

struct zapi_evpn_name bgpd_name(enum zapi_evpn_kind kind, vni_t vni)
{
	const struct zevpn_inst_entry *e = inventory_of(kind, vni);
	struct zapi_evpn_name name;

	if (e)
		return name_of(e);
	if (kind == ZAPI_EVPN_L2)
		zapi_evpn_name_l2(&name, "none", "none", "", vni);
	else
		zapi_evpn_name_l3(&name, "none", "none", vni);
	return name;
}

void bgpd_ask_l2(vni_t vni)
{
	struct zapi_evpn_name name = bgpd_name(ZAPI_EVPN_L2, vni);

	ask(&name, ++bgpd.last_id);
}

uint64_t bgpd_life(vni_t vni)
{
	const struct zevpn_inst_entry *e = inventory_of(ZAPI_EVPN_L2, vni);

	return e ? e->incarnation : 0;
}

void bgpd_name_put(struct stream *s, enum zapi_evpn_kind kind, vni_t vni)
{
	struct zapi_evpn_name name = bgpd_name(kind, vni);

	zapi_evpn_name_encode(s, &name);
}

void bgpd_sync(void)
{
	struct zserv *client = (struct zserv *)bgpd.session;
	struct known_vrf *underlay = vrf_of_name(bgpd.underlay);
	struct zmsghdr hdr = { .command = ZEBRA_EVPN_REPLAY_SYNC };
	struct stream *s;

	/* bgpd sends one for a replay it took, no other */
	if (!bgpd.sync_due || !client || !underlay)
		return;
	hdr.vrf_id = underlay->vrf_id;
	bgpd.sync_due = false;
	bgpd.sync = ++bgpd.last_id;
	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	stream_putl(s, bgpd.sync);
	zebra_vxlan_evpn_replay_sync(client, &hdr, s, zebra_vrf_lookup_by_id(hdr.vrf_id));
	stream_free(s);
}

void bgpd_holds_text(const char *vrf, char *buf, size_t size)
{
	const struct tenant *t = tenant_of(vrf);
	const struct cached_prefix *c;
	char p[PREFIX_STRLEN];

	buf[0] = '\0';
	if (!t || !t->instance) {
		strlcpy(buf, "no instance", size);
		return;
	}
	if (t->published)
		snprintfrr(buf, size, "L3VNI %u", t->published);
	darr_foreach_p (t->prefixes, c) {
		snprintfrr(p, sizeof(p), "%pFX", &c->p);
		/* one route for the bridge domains that have it */
		if (!strstr(buf, p))
			snprintfrr(buf + strlen(buf), size - strlen(buf), "%s%s",
				   buf[0] ? ", " : "", p);
	}
	if (!buf[0])
		strlcpy(buf, "-", size);
}

void bgpd_bd_text(vni_t vni, char *buf, size_t size)
{
	const struct bound_bd *bd = bd_of(vni);
	const struct cached_host *h;

	strlcpy(buf, !bd ? "none" : bd->stale ? "stale" : "there", size);
	if (!bd)
		return;
	darr_foreach_p (bd->hosts, h)
		snprintfrr(buf + strlen(buf), size - strlen(buf), "%s%s%s",
			   h == bd->hosts ? ": " : ", ", h->text, h->early ? " early" : "");
}

void bgpd_bd_outlived(vni_t vni, vrf_id_t tenant, const char *host)
{
	struct bound_bd *bd = bd_add(vni, tenant);
	struct cached_host *h = darr_append(bd->hosts);

	bd->stale = true;
	*h = (struct cached_host){};
	strlcpy(h->text, host, sizeof(h->text));
}

bool bgpd_bound(const char *vrf)
{
	const struct tenant *t = tenant_of(vrf);

	return t && t->bound;
}

bool bgpd_replay_out(void)
{
	return bgpd.replay != 0;
}

bool bgpd_sent_prefix(vrf_id_t vrf_id, const char *p)
{
	unsigned int i;

	for (i = 0; i < darr_len(on_wire); i++)
		if (on_wire[i].vrf_id == vrf_id && strmatch(on_wire[i].text, p))
			return true;
	return false;
}
