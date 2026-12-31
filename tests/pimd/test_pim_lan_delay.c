// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The delays that the routers of one LAN agree on. RFC 7761 4.3.3 and RFC 3973
 * 4.3.5: each router takes the largest propagation delay and the largest override
 * interval that any router of the LAN says in its Hello, its own among them, and
 * the defaults as long as one of them says none.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "if.h"
#include "privs.h"
#include "vrf.h"

#include "pimd/pimd.h"
#include "pimd/pim_autorp.h"
#include "pimd/pim_dm.h"
#include "pimd/pim_hello.h"
#include "pimd/pim_iface.h"
#include "pimd/pim_instance.h"
#include "pimd/pim_msdp.h"
#include "pimd/pim_neighbor.h"
#include "pimd/pim_nht.h"
#include "pimd/pim_oil.h"
#include "pimd/pim_pim.h"
#include "pimd/pim_rp.h"
#include "pimd/pim_ssm.h"
#include "pimd/pim_upstream.h"
#include "pimd/pim_zebra.h"

struct zebra_privs_t pimd_privs;

static struct interface *eth0;
static struct pim_interface *pim_ifp;
static int failed;

/* The kernel takes each route. */
int setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{
	return 0;
}

struct delays {
	/* a Hello without the option when that is false */
	bool said;
	uint16_t propagation, override;
};

static const struct delays silent = {};
static const struct delays none = { true, 0, 0 };
static const struct delays fast = { true, 50, 100 };
static const struct delays slow = { true, 700, 5000 };
static const struct delays usual = {
	true,
	PIM_DEFAULT_PROPAGATION_DELAY_MSEC,
	PIM_DEFAULT_OVERRIDE_INTERVAL_MSEC,
};
/* the largest values that the option can have */
static const struct delays longest = { true, 0x7fff, 0xffff };

#define N_NEIGHBORS 2

static pim_addr neighbor_addr(int number)
{
	pim_addr addr = {};

#if PIM_IPV == 4
	inet_pton(AF_INET, number ? "10.0.0.3" : "10.0.0.2", &addr);
#else
	inet_pton(AF_INET6, number ? "fe80::3" : "fe80::2", &addr);
#endif
	return addr;
}

/* the holdtime comes first: type, length and two octets */
#define DELAY_AT  6
#define DELAY_LEN 8

static void hello(int number, const struct delays *delays, uint32_t generation_id)
{
	uint8_t tlv[256];
	int len;

	len = pim_hello_build_tlv(eth0, tlv, sizeof(tlv), 105, 1, generation_id,
				  delays->propagation, delays->override, 0);
	assert(len > DELAY_AT + DELAY_LEN);
	if (!delays->said) {
		len -= DELAY_LEN;
		memmove(tlv + DELAY_AT, tlv + DELAY_AT + DELAY_LEN, len - DELAY_AT);
	}
	pim_hello_recv(eth0, neighbor_addr(number), tlv, len);
	assert(pim_neighbor_find(eth0, neighbor_addr(number), false));
}

static void own(const struct delays *delays)
{
	pim_ifp->pim_propagation_delay_msec = delays->propagation;
	pim_ifp->pim_override_interval_msec = delays->override;
}

/* What is right, from what each router said last. A neighbor that is NULL is not there. */
static bool agreed(const struct delays *self, const struct delays *const *neighbors)
{
	int propagation = self->propagation, override = self->override;

	for (int i = 0; i < N_NEIGHBORS; i++) {
		if (!neighbors[i])
			continue;
		if (!neighbors[i]->said) {
			propagation = usual.propagation;
			override = usual.override;
			break;
		}
		propagation = MAX(propagation, neighbors[i]->propagation);
		override = MAX(override, neighbors[i]->override);
	}
	return pim_if_effective_propagation_delay_msec(eth0) == propagation &&
	       pim_if_effective_override_interval_msec(eth0) == override &&
	       (int)pim_if_jp_override_interval_msec(eth0) == propagation + override;
}

enum what { LEAVES, SAYS_NOTHING, SAYS_NONE, SAYS_FAST, SAYS_SLOW, N_WHAT };

static const struct delays *const what_delays[N_WHAT] = {
	[SAYS_NOTHING] = &silent,
	[SAYS_NONE] = &none,
	[SAYS_FAST] = &fast,
	[SAYS_SLOW] = &slow,
};

#define N_STEPS 4

/*
 * Each order of so many events, from a LAN without a neighbor. Without "again" a
 * router that is there says no other values.
 */
static void ask_orders(const char *name, const struct delays *self, bool again)
{
	const int n_events = N_NEIGHBORS * N_WHAT;
	int n_orders = 1, wrong = 0;

	own(self);
	for (int i = 0; i < N_STEPS; i++)
		n_orders *= n_events;
	for (int order = 0; order < n_orders; order++) {
		const struct delays *said[N_NEIGHBORS] = {};

		for (int i = 0, rest = order; i < N_STEPS; i++, rest /= n_events) {
			int number = rest % n_events / N_WHAT;
			enum what what = rest % n_events % N_WHAT;

			if (what == LEAVES) {
				struct pim_neighbor *neigh;

				neigh = pim_neighbor_find(eth0, neighbor_addr(number), false);
				if (neigh)
					pim_neighbor_delete(eth0, neigh, "it leaves");
			} else {
				if (said[number] && !again)
					continue;
				hello(number, what_delays[what], 1);
			}
			said[number] = what_delays[what];
			wrong += !agreed(self, said);
		}
		pim_neighbor_delete_all(eth0, "the next order");
	}
	printf("%s: %s\n", name, wrong ? "failed!" : "OK");
	failed += !!wrong;
}

/* A router that starts again has a new generation, and may say something else. */
static void ask_new_generation(void)
{
	const struct delays *said[N_NEIGHBORS] = { &slow, &fast };
	bool good;

	own(&fast);
	hello(0, &slow, 1);
	hello(1, &fast, 1);
	good = agreed(&fast, said);
	hello(0, &fast, 2);
	said[0] = &fast;
	good &= agreed(&fast, said);
	pim_neighbor_delete_all(eth0, "done");
	printf("a neighbor that starts again: %s\n", good ? "OK" : "failed!");
	failed += !good;
}

/*
 * Three routers, each with values of its own. One waits with a Prune, another one
 * sends its Join within its override interval, and that one is on its way for the
 * propagation delay: no wait is over before that.
 */
static void ask_each_router(void)
{
	static const struct delays *const values[] = { &none, &fast, &usual, &slow, &longest };
	const int n = array_size(values);
	bool good = true;

	for (int lan = 0; lan < n * n * n; lan++) {
		const struct delays *routers[] = { values[lan % n], values[lan / n % n],
						   values[lan / n / n] };
		int wait = INT_MAX, join = 0;

		for (int self = 0; self < 3; self++) {
			own(routers[self]);
			hello(0, routers[(self + 1) % 3], 1);
			hello(1, routers[(self + 2) % 3], 1);
			wait = MIN(wait, (int)pim_if_jp_override_interval_msec(eth0));
			join = MAX(join, routers[self]->propagation +
						 pim_if_effective_override_interval_msec(eth0));
			pim_neighbor_delete_all(eth0, "the next router");
		}
		good &= wait >= join;
	}
	printf("the wait of each router covers the Join of each other one: %s\n",
	       good ? "OK" : "failed!");
	failed += !good;
}

static void instance_start(void)
{
	struct pim_instance *pim;
	struct vrf *vrf;

	router = XCALLOC(MTYPE_TMP, sizeof(*router));
	router->master = event_master_create(NULL);
	zprivs_preinit(&pimd_privs);
	vrf_init(NULL, NULL, NULL, NULL);
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	pim_zebra_init();

	pim = XCALLOC(MTYPE_TMP, sizeof(*pim));
	pim->vrf = vrf;
	vrf->info = pim;
	multicast_interface_list_init(&pim->mif_list);
	pim_ssm_init(pim);
	pim_dm_init(pim);
	pim_nht_init(pim);
	pim_rp_init(pim);
	pim_oil_init(pim);
	pim_upstream_init(pim);
#if PIM_IPV == 4
	pim_msdp_init(pim, router->master);
	pim_autorp_init(pim);
#endif
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	cmd_init(1);
	debug_init();
	instance_start();
	eth0 = if_get_by_name("eth0", VRF_DEFAULT, VRF_DEFAULT_NAME);
	if_set_index(eth0, 1);
	pim_ifp = pim_if_new(eth0, false, true, false, false);

	ask_orders("neighbors that say one thing", &none, false);
	ask_orders("a neighbor that says something else later", &none, true);
	ask_orders("this router says less than some", &fast, false);
	ask_orders("this router says more than each neighbor", &longest, false);
	ask_orders("this router and neighbors that say something else later", &usual, true);
	ask_new_generation();
	ask_each_router();

	/* the instance and its timers go with the program */
	fflush(stdout);
	_exit(failed ? 1 : 0);
}
