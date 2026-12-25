// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VNIs of the kernel that nobody declares, in zebra, see
 * zebra_evpn_undeclared_wire.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "frrevent.h"
#include "json.h"
#include "log.h"
#include "memory.h"
#include "vty.h"

#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_undeclared.h"
#include "zebra/zebra_evpn_undeclared_wire.h"
#include "zebra/zebra_router.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_UNDECLARED, "EVPN undeclared VNIs");

/* a look comes so many seconds behind a bell */
#define LOOK_DELAY 10
/* the most entries of a line of the log, and VNIs of the show's text */
#define LINE_ENTRIES 10
#define TEXT_VNIS    32
/* the most names of devices for each of them */
#define LINE_DEVICES 4
#define TEXT_DEVICES 32

/* A VNI on one of its devices */
struct carrier {
	vni_t vni;
	ifindex_t ifindex;
	char device[IFNAMSIZ];
};

/* The list and what it comes from. All but the list are darrs */
struct undeclared {
	/* by VNI, the devices of one in the order of their indexes */
	struct carrier *carriers;
	/* the VNIs of the last commit, and those carried that are none of them */
	vni_t *declared;
	struct zevpn_vnis vnis;
	/* the devices whose VNIs zebra cannot tell */
	struct carrier *unknown;
};

/* what the last look left: the VNIs that wait for the next one, and all it has logged */
static struct zevpn_vnis vnis_waiting;
static struct zevpn_vnis vnis_logged;
static struct event *t_look;

/* what a read of the services tree walks */
static struct undeclared tree_list;

static int carrier_cmp(const void *a, const void *b)
{
	const struct carrier *x = a, *y = b;
	int r = numcmp(x->vni, y->vni);

	return r ? r : numcmp(x->ifindex, y->ifindex);
}

static int vni_cmp(const void *a, const void *b)
{
	const vni_t *x = a, *y = b;

	return numcmp(*x, *y);
}

/* In rising order, each once */
static void vnis_sort(vni_t *vnis)
{
	size_t n = 0;

	if (!vnis)
		return;
	qsort(vnis, darr_len(vnis), sizeof(*vnis), vni_cmp);
	for (size_t i = 0; i < darr_len(vnis); i++)
		if (!n || vnis[n - 1] != vnis[i])
			vnis[n++] = vnis[i];
	darr_setlen(vnis, n);
}

static struct zevpn_vnis vnis_of(vni_t *vnis)
{
	return (struct zevpn_vnis){ .vni = vnis, .n = darr_len(vnis) };
}

/* Room for n VNIs, a darr that is as long as that */
static vni_t *vnis_room(size_t n)
{
	vni_t *vnis = NULL;

	if (n)
		darr_append_n(vnis, n);
	return vnis;
}

/*
 * The only writer of a list or set that is kept. The pure functions fill room
 * for the most there can be: what stays is a copy as large as what they gave,
 * and nothing for none.
 */
static void vnis_keep(struct zevpn_vnis *kept, const struct zevpn_vnis *vnis)
{
	XFREE(MTYPE_ZEVPN_UNDECLARED, kept->vni);
	kept->n = vnis->n;
	if (!vnis->n)
		return;
	kept->vni = XMALLOC(MTYPE_ZEVPN_UNDECLARED, vnis->n * sizeof(*vnis->vni));
	memcpy(kept->vni, vnis->vni, vnis->n * sizeof(*vnis->vni));
}

static void vnis_drop(struct zevpn_vnis *kept)
{
	vnis_keep(kept, &(struct zevpn_vnis){});
}

static void undeclared_free(struct undeclared *u)
{
	darr_free(u->carriers);
	darr_free(u->declared);
	vnis_drop(&u->vnis);
	darr_free(u->unknown);
}

static void carrier_add(struct carrier **carriers, const struct zevpn_dev_record *device, vni_t vni)
{
	struct carrier *c = darr_append(*carriers);

	c->vni = vni;
	c->ifindex = device->ifindex;
	strlcpy(c->device, device->name, sizeof(c->device));
}

/* The VNIs of the rows of a single device's port. False: zebra cannot tell them */
static bool rows_carry(struct undeclared *u, const struct zevpn_port_view *view)
{
	const struct zevpn_port_facts *facts;

	switch (zevpn_port_standing(view)) {
	case ZEVPN_PORT_REFUSED:
	case ZEVPN_PORT_WAITING:
	case ZEVPN_PORT_CONTRADICTION:
		return false;
	case ZEVPN_PORT_NONE:
	case ZEVPN_PORT_ENDED:
		return true;
	case ZEVPN_PORT_CURRENT:
		break;
	}
	if (!view->part || !view->part->seen)
		return false;
	facts = &view->part->facts;
	for (uint32_t i = 0; i < facts->count; i++) {
		const struct zevpn_port_row *row = &facts->rows[i];

		for (int n = 0; row->vni && n <= row->end - row->vlan; n++)
			carrier_add(&u->carriers, view->device, row->vni + n);
	}
	return true;
}

/* The same for any VXLAN device */
static bool device_carries(struct undeclared *u, const struct zevpn_port_view *view)
{
	const struct zevpn_link_facts *facts = &view->device->facts;

	/* the record is older than the device */
	if (view->refused)
		return false;
	switch (facts->vxlan_mode) {
	case ZEVPN_VXLAN_MODE_UNKNOWN:
		return false;
	case ZEVPN_VXLAN_MODE_PER_VNI:
		if (facts->vni_fact == ZEVPN_FACT_VALUE)
			carrier_add(&u->carriers, view->device, facts->vni);
		return facts->vni_fact != ZEVPN_FACT_UNKNOWN;
	case ZEVPN_VXLAN_MODE_SINGLE:
		return rows_carry(u, view);
	}
	return false;
}

static void device_add(const struct zevpn_dev_record *record, void *arg)
{
	struct undeclared *u = arg;
	struct zevpn_port_view view;

	if (!zevpn_port_view_of(record->ifindex, &view))
		return;
	if (!device_carries(u, &view))
		carrier_add(&u->unknown, record, 0);
}

/* The list of now. The caller frees it */
static void undeclared_now(struct undeclared *u)
{
	const struct zevpn_inst_entry *inventory = zevpn_inventory_declared(), *e;
	struct zevpn_vnis carried, declared, list;
	vni_t *vnis = NULL, *room;
	struct carrier *c;

	memset(u, 0, sizeof(*u));
	darr_foreach_p (inventory, e)
		if (e->key.kind != ZEVPN_INST_CONSUMER)
			*darr_append(u->declared) = e->vni;
	vnis_sort(u->declared);
	zevpn_dev_walk(device_add, u);
	if (u->carriers)
		qsort(u->carriers, darr_len(u->carriers), sizeof(*u->carriers), carrier_cmp);
	darr_foreach_p (u->carriers, c)
		if (!vnis || *darr_last(vnis) != c->vni)
			*darr_append(vnis) = c->vni;

	carried = vnis_of(vnis);
	declared = vnis_of(u->declared);
	room = vnis_room(carried.n);
	list = vnis_of(room);
	zevpn_undeclared(&carried, &declared, &list);
	vnis_keep(&u->vnis, &list);
	darr_free(room);
	darr_free(vnis);
}

/* The place of the first VNI above vni in a list that rises */
static size_t vnis_above(const struct zevpn_vnis *vnis, vni_t vni)
{
	size_t lo = 0, hi = vnis->n, mid;

	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		if (vnis->vni[mid] > vni)
			hi = mid;
		else
			lo = mid + 1;
	}
	return lo;
}

/* The devices of vni, one behind the other, and how many there are */
static const struct carrier *carriers_of(const struct undeclared *u, vni_t vni, size_t *count)
{
	size_t lo = 0, hi = darr_len(u->carriers), mid;

	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		if (u->carriers[mid].vni < vni)
			lo = mid + 1;
		else
			hi = mid;
	}
	*count = 0;
	while (lo + *count < darr_len(u->carriers) && u->carriers[lo + *count].vni == vni)
		(*count)++;
	return *count ? &u->carriers[lo] : NULL;
}

static bool same_devices(const struct undeclared *u, vni_t a, vni_t b)
{
	size_t na, nb;
	const struct carrier *x = carriers_of(u, a, &na), *y = carriers_of(u, b, &nb);

	if (na != nb)
		return false;
	for (size_t i = 0; i < na; i++)
		if (x[i].ifindex != y[i].ifindex)
			return false;
	return true;
}

/* Appends the names of count devices to text, at most max of them */
static void devices_text(char **text, const struct carrier *devices, size_t count, size_t max)
{
	for (size_t i = 0; i < count && i < max; i++)
		darr_in_strcatf(*text, "%s%s", i ? ", " : "", devices[i].device);
	if (count > max)
		darr_in_strcatf(*text, " and %zu more", count - max);
}

/* One line for the VNIs lines, which the list has. Neighbors on the same devices are one entry */
static void lines_log(const struct undeclared *u, const struct zevpn_vnis *lines)
{
	const struct carrier *devices;
	unsigned int entries = 0;
	size_t i = 0, last, count;
	char *text = NULL;

	for (; i < lines->n && entries < LINE_ENTRIES; i = last + 1, entries++) {
		last = i;
		while (last + 1 < lines->n && lines->vni[last + 1] == lines->vni[last] + 1 &&
		       same_devices(u, lines->vni[i], lines->vni[last + 1]))
			last++;
		darr_in_strcatf(text, "%s%u", entries ? ", " : "", lines->vni[i]);
		if (last > i)
			darr_in_strcatf(text, "-%u", lines->vni[last]);
		darr_in_strcat(text, " on ");
		devices = carriers_of(u, lines->vni[i], &count);
		devices_text(&text, devices, count, LINE_DEVICES);
	}
	if (i < lines->n)
		darr_in_strcatf(text, " and %zu more", lines->n - i);
	zlog_warn("EVPN: %zu VXLAN VNI%s of the kernel %s declared by no bridge domain or tenant: %s (show evpn)",
		  lines->n, lines->n == 1 ? "" : "s", lines->n == 1 ? "is" : "are", text);
	darr_free(text);
}

static void undeclared_look(struct event *event)
{
	struct zevpn_undeclared_step step = {};
	struct zevpn_vnis declared;
	struct undeclared u;
	vni_t *lines, *waiting, *logged;

	undeclared_now(&u);
	declared = vnis_of(u.declared);
	lines = vnis_room(u.vnis.n);
	waiting = vnis_room(u.vnis.n);
	logged = vnis_room(u.vnis.n + vnis_logged.n);
	step.lines.vni = lines;
	step.waiting.vni = waiting;
	step.logged.vni = logged;
	zevpn_undeclared_look(&u.vnis, &declared, &vnis_waiting, &vnis_logged,
			      zrouter.mgmt_config_ready, zevpn_domain_declared(), &step);
	if (step.lines.n)
		lines_log(&u, &step.lines);

	vnis_keep(&vnis_waiting, &step.waiting);
	vnis_keep(&vnis_logged, &step.logged);
	darr_free(lines);
	darr_free(waiting);
	darr_free(logged);
	undeclared_free(&u);
	if (step.again)
		zevpn_undeclared_bell();
}

void zevpn_undeclared_bell(void)
{
	/* nothing while it runs: a device that changes all the time does not hold it off */
	event_add_timer(zrouter.master, undeclared_look, NULL, LOOK_DELAY, &t_look);
}

static void show_text(struct vty *vty, const struct undeclared *u)
{
	const struct carrier *devices;
	char *text = NULL;
	size_t count;

	if (u->vnis.n)
		vty_out(vty, "Undeclared VNIs: %zu\n", u->vnis.n);
	for (size_t i = 0; i < u->vnis.n && i < TEXT_VNIS; i++) {
		devices = carriers_of(u, u->vnis.vni[i], &count);
		devices_text(&text, devices, count, TEXT_DEVICES);
		vty_out(vty, "  %u on %s\n", u->vnis.vni[i], text);
		darr_free(text);
	}
	if (u->vnis.n > TEXT_VNIS)
		vty_out(vty, "  and %zu more\n", u->vnis.n - TEXT_VNIS);
	if (darr_len(u->unknown)) {
		devices_text(&text, u->unknown, darr_len(u->unknown), TEXT_DEVICES);
		vty_out(vty, "VXLAN devices whose VNIs are not known: %s\n", text);
		darr_free(text);
	}
}

static void show_json(struct json_object *json, const struct undeclared *u)
{
	struct json_object *vnis, *entry, *names;
	const struct carrier *devices, *c;
	size_t count;

	if (u->vnis.n) {
		vnis = json_object_new_array();
		for (size_t v = 0; v < u->vnis.n; v++) {
			entry = json_object_new_object();
			names = json_object_new_array();
			devices = carriers_of(u, u->vnis.vni[v], &count);
			for (size_t i = 0; i < count; i++)
				json_object_array_add(names,
						      json_object_new_string(devices[i].device));
			json_object_int_add(entry, "vni", u->vnis.vni[v]);
			json_object_object_add(entry, "devices", names);
			json_object_array_add(vnis, entry);
		}
		json_object_object_add(json, "undeclaredVnis", vnis);
	}
	if (darr_len(u->unknown)) {
		names = json_object_new_array();
		darr_foreach_p (u->unknown, c)
			json_object_array_add(names, json_object_new_string(c->device));
		json_object_object_add(json, "undeclaredUnknownDevices", names);
	}
}

void zevpn_undeclared_show(struct vty *vty, struct json_object *json)
{
	static const char reason[] = "no configuration yet";
	struct undeclared u;

	/* every VNI would be in the list for the length of a start */
	if (!zrouter.mgmt_config_ready) {
		if (json)
			json_object_string_add(json, "undeclaredVnisReason", reason);
		else
			vty_out(vty, "Undeclared VNIs: not known, %s\n", reason);
		return;
	}
	undeclared_now(&u);
	if (json)
		show_json(json, &u);
	else
		show_text(vty, &u);
	undeclared_free(&u);
}

void zevpn_undeclared_read(void)
{
	undeclared_free(&tree_list);
	if (zrouter.mgmt_config_ready)
		undeclared_now(&tree_list);
}

vni_t zevpn_undeclared_read_above(vni_t vni)
{
	size_t i = vnis_above(&tree_list.vnis, vni);

	return i < tree_list.vnis.n ? tree_list.vnis.vni[i] : 0;
}

bool zevpn_undeclared_read_has(vni_t vni)
{
	return vni && zevpn_undeclared_read_above(vni - 1) == vni;
}

const char *zevpn_undeclared_read_device(vni_t vni, const char *device)
{
	const struct carrier *c;
	size_t count;

	if (!device) {
		/* an entry whose VNI left the copy has none */
		if (!zevpn_undeclared_read_has(vni))
			return NULL;
		return carriers_of(&tree_list, vni, &count)->device;
	}
	/* the name is the one in the copy, so it tells its place there */
	c = container_of((const char(*)[IFNAMSIZ])device, struct carrier, device) + 1;
	if (c == tree_list.carriers + darr_len(tree_list.carriers) || c->vni != vni)
		return NULL;
	return c->device;
}

void zevpn_undeclared_terminate(void)
{
	event_cancel(&t_look);
	vnis_drop(&vnis_waiting);
	vnis_drop(&vnis_logged);
	undeclared_free(&tree_list);
}
