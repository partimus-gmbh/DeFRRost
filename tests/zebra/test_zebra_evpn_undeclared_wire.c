// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the list of undeclared VNIs costs: the memory that stays behind a look
 * and behind a read of the services tree, and the work of reading the devices
 * of one VNI. The devices, the inventory and the domain are stand-ins.
 *
 * Memory is what all types of lib/memory.h have allocated. Work is the number
 * of basic blocks that run: this file, with the code under test in it, is
 * compiled with -fsanitize-coverage=trace-pc, which calls the counter below in
 * each of them.
 */

#include "zebra/zebra_evpn_undeclared_wire.c"

#include "memory.h"
#include "printfrr.h"

#include "zebra/rib.h"

/* one more than a power of two: room that doubles as it grows is seen */
#define MANY 4097
/* a power of two: such room is as large as what is in it */
#define EVEN 4096
/* the devices of one VNI */
#define DEVICES 4000
/* what an allocation may take on top */
#define SLACK 64
/* a step to the next device takes no more blocks than this */
#define STEP_BLOCKS 50

DEFINE_MGROUP(ZEBRA, "zebra");

struct zebra_router zrouter;

/* atomic: the compiler adds the calls that count late, and would take it for unchanged */
static _Atomic unsigned long blocks;
static int failed;

/* the compiler knows it, no header has it */
__typeof__(void(void)) __sanitizer_cov_trace_pc;

__attribute__((no_sanitize_coverage)) void __sanitizer_cov_trace_pc(void)
{
	atomic_fetch_add_explicit(&blocks, 1, memory_order_relaxed);
}

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ------------------------------------------------------------------ */
/* stand-ins                                                          */
/* ------------------------------------------------------------------ */

static unsigned int devices;
/* all devices carry this VNI, 0: each has one of its own */
static vni_t shared_vni;
static bool domain;
/* an entry for each device: declared, or not */
static struct zevpn_inst_entry *inventory;
static bool declared;

static vni_t device_vni(unsigned int i)
{
	return shared_vni ? shared_vni : 1000 + i;
}

static const struct zevpn_dev_record *device_record(ifindex_t ifindex)
{
	static struct zevpn_dev_record record;

	record.ifindex = ifindex;
	snprintfrr(record.name, sizeof(record.name), "vx%d", ifindex);
	record.facts.vxlan_mode = ZEVPN_VXLAN_MODE_PER_VNI;
	record.facts.vni_fact = ZEVPN_FACT_VALUE;
	/* the last device is the only one with the VNI behind the shared one */
	record.facts.vni = device_vni(ifindex - 1);
	if (shared_vni && (unsigned int)ifindex == devices)
		record.facts.vni++;
	return &record;
}

void zevpn_dev_walk(void (*fn)(const struct zevpn_dev_record *record, void *arg), void *arg)
{
	for (unsigned int i = 0; i < devices; i++)
		fn(device_record(i + 1), arg);
}

bool zevpn_port_view_of(ifindex_t ifindex, struct zevpn_port_view *view)
{
	*view = (struct zevpn_port_view){ .device = device_record(ifindex) };
	return true;
}

enum zevpn_port_standing zevpn_port_standing(const struct zevpn_port_view *view)
{
	return ZEVPN_PORT_NONE;
}

const struct zevpn_inst_entry *zevpn_inventory_declared(void)
{
	return declared ? inventory : NULL;
}

bool zevpn_domain_declared(void)
{
	return domain;
}

/* So many devices, each with a VNI of its own */
static void devices_set(unsigned int count)
{
	devices = count;
	darr_free(inventory);
	for (unsigned int i = 0; i < count; i++)
		darr_appendz(inventory)->vni = device_vni(i);
}

/* ------------------------------------------------------------------ */
/* memory                                                             */
/* ------------------------------------------------------------------ */

static int type_bytes(void *arg, struct memgroup *mg, struct memtype *mt)
{
	size_t *sum = arg;

	if (mt)
		*sum += atomic_load_explicit(&mt->total, memory_order_relaxed);
	return 0;
}

static size_t bytes(void)
{
	size_t sum = 0;

	qmem_walk(type_bytes, &sum);
	return sum;
}

/* One look. How much more is allocated behind it than in the beginning */
static size_t look(size_t empty)
{
	undeclared_look(NULL);
	return bytes() - empty;
}

static bool holds(size_t kept, size_t vnis)
{
	return kept >= vnis * sizeof(vni_t) && kept <= vnis * sizeof(vni_t) + (vnis ? SLACK : 0);
}

static void looks(void)
{
	size_t empty;

	devices_set(MANY);
	/* the timer is there before and stays: only the sets make a difference */
	zevpn_undeclared_bell();
	empty = bytes();

	domain = false;
	check("a look without a domain leaves nothing allocated", holds(look(empty), 0));
	domain = true;
	check("behind the first look there is room for the VNIs that wait, and no more",
	      holds(look(empty), MANY));
	check("behind the second look there is room for the logged VNIs, and no more",
	      holds(look(empty), MANY));
	declared = true;
	check("behind a look that finds all of them declared nothing is allocated",
	      holds(look(empty), 0));
	declared = false;
	zevpn_undeclared_terminate();
}

/* How much is allocated for the copy that a read of the tree walks */
static size_t read_bytes(bool all_declared)
{
	size_t before = bytes(), after;

	declared = all_declared;
	zevpn_undeclared_read();
	after = bytes();
	declared = false;
	zevpn_undeclared_terminate();
	return after - before;
}

static void read_list(void)
{
	devices_set(EVEN);
	/* the copy has each VNI as an undeclared or as a declared one */
	check("the copy for a read has no room for VNIs that are not in the list",
	      read_bytes(true) <= read_bytes(false) + SLACK);
}

/* ------------------------------------------------------------------ */
/* work                                                               */
/* ------------------------------------------------------------------ */

static void read_devices(void)
{
	unsigned long start, most = 0, all = 0;
	const char *name = NULL;
	unsigned int count = 0;
	bool in_order = true;
	char expected[IFNAMSIZ];

	/* one more, which carries the next VNI */
	devices = DEVICES + 1;
	shared_vni = 900;
	zevpn_undeclared_read();
	do {
		start = blocks;
		name = zevpn_undeclared_read_device(shared_vni, name);
		start = blocks - start;
		all += start;
		/* the first one is searched */
		if (count)
			most = MAX(most, start);
		if (!name)
			break;
		snprintfrr(expected, sizeof(expected), "vx%u", ++count);
		in_order = in_order && strmatch(name, expected);
	} while (count <= DEVICES);
	check("a read gives each device of a VNI once, in order, and none of the next VNI",
	      in_order && count == DEVICES);
	check("the blocks that run are counted", all >= DEVICES);
	printf("  at most %lu blocks for a step, %lu for %u devices\n", most, all, DEVICES);
	check("a step to the next device does not depend on how many there are",
	      most <= STEP_BLOCKS);
	check("the devices of one VNI are read in steps that grow with their number only",
	      all <= (unsigned long)STEP_BLOCKS * DEVICES);
	name = zevpn_undeclared_read_device(shared_vni + 1, NULL);
	check("the one device of the next VNI is its first and its last",
	      name && strmatch(name, "vx4001") &&
		      !zevpn_undeclared_read_device(shared_vni + 1, name));
	shared_vni = 0;
	zevpn_undeclared_terminate();
}

int main(void)
{
	zrouter.master = event_master_create("test");
	zrouter.mgmt_config_ready = true;

	looks();
	read_list();
	read_devices();

	darr_free(inventory);
	event_master_free(zrouter.master);
	return failed;
}
