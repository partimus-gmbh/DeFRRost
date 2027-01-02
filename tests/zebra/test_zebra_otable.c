// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The order of a VRF's tables addressed by an explicit table id
 * (zebra/zebra_vrf.h): the comparison of the sorted container is a total
 * order over the whole range of table ids, so every table inserted is
 * found again and iteration runs in ascending order.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_vrf.h"

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/*
 * Insert the ids in the given order into an empty container of one
 * address family, then check that each is found and that iteration is
 * ascending. Returns false and reports the first problem on stderr.
 */
static bool insert_find_iterate(const uint32_t *ids, size_t n)
{
	struct otable_head head;
	struct other_route_table *items;
	struct other_route_table *ot;
	struct other_route_table key = {};
	bool ok = true;
	bool first = true;
	uint32_t prev = 0;
	size_t count = 0;
	size_t i;

	items = calloc(n, sizeof(*items));
	assert(items);
	otable_init(&head);

	for (i = 0; i < n; i++) {
		items[i].afi = AFI_IP;
		items[i].safi = SAFI_UNICAST;
		items[i].table_id = ids[i];
		if (otable_add(&head, &items[i])) {
			fprintf(stderr, "  id %u: already present\n", ids[i]);
			ok = false;
		}
	}

	key.afi = AFI_IP;
	key.safi = SAFI_UNICAST;
	for (i = 0; i < n; i++) {
		key.table_id = ids[i];
		ot = otable_find(&head, &key);
		if (ot != &items[i]) {
			fprintf(stderr, "  id %u: not found\n", ids[i]);
			ok = false;
		}
	}

	frr_each (otable, &head, ot) {
		if (!first && ot->table_id <= prev) {
			fprintf(stderr, "  id %u after %u\n", ot->table_id, prev);
			ok = false;
		}
		first = false;
		prev = ot->table_id;
		count++;
	}
	if (count != n) {
		fprintf(stderr, "  %zu entries iterated, %zu inserted\n", count, n);
		ok = false;
	}

	while (otable_pop(&head))
		;
	otable_fini(&head);
	free(items);
	return ok;
}

static void check_sequence(void)
{
	static const uint32_t ids[] = {
		100,	    3000000100, 2000000100, 2000000101,
		2000000102, 2000000103, 2000000104, 2000000105,
	};

	result("ids more than 2^31 apart are found and iterated in order",
	       insert_find_iterate(ids, array_size(ids)));
}

/* next permutation in lexicographic order of the indexes, false at the end */
static bool next_permutation(size_t *p, size_t n)
{
	size_t i, j, tmp;

	if (n < 2)
		return false;
	i = n - 1;
	while (i > 0 && p[i - 1] >= p[i])
		i--;
	if (i == 0)
		return false;
	j = n - 1;
	while (p[j] <= p[i - 1])
		j--;
	tmp = p[i - 1];
	p[i - 1] = p[j];
	p[j] = tmp;
	for (j = n - 1; i < j; i++, j--) {
		tmp = p[i];
		p[i] = p[j];
		p[j] = tmp;
	}
	return true;
}

static void check_permutations(void)
{
	static const uint32_t ids[] = {
		0, 1, 0x7fffffff, 0x80000000, 0x80000001, 0xffffffff,
	};
	size_t n = array_size(ids);
	size_t p[array_size(ids)];
	uint32_t order[array_size(ids)];
	size_t i;
	bool ok = true;

	for (i = 0; i < n; i++)
		p[i] = i;
	do {
		for (i = 0; i < n; i++)
			order[i] = ids[p[i]];
		if (!insert_find_iterate(order, n)) {
			fprintf(stderr, "  insertion order:");
			for (i = 0; i < n; i++)
				fprintf(stderr, " %u", order[i]);
			fprintf(stderr, "\n");
			ok = false;
			break;
		}
	} while (next_permutation(p, n));

	result("ids around 0, 2^31 and 2^32-1 in every insertion order", ok);
}

static int sign(int v)
{
	return (v > 0) - (v < 0);
}

static void check_order(void)
{
	static const afi_t afis[] = { AFI_IP, AFI_IP6, AFI_L2VPN };
	static const safi_t safis[] = { SAFI_UNICAST, SAFI_MULTICAST, SAFI_MPLS_VPN };
	static const uint32_t ids[] = {
		0, 1, 254, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe, 0xffffffff,
	};
	struct other_route_table set[array_size(afis) * array_size(safis) * array_size(ids)];
	size_t n = 0, a, b, c;
	bool antisym = true, trans = true;

	for (a = 0; a < array_size(afis); a++)
		for (b = 0; b < array_size(safis); b++)
			for (c = 0; c < array_size(ids); c++) {
				memset(&set[n], 0, sizeof(set[n]));
				set[n].afi = afis[a];
				set[n].safi = safis[b];
				set[n].table_id = ids[c];
				n++;
			}

	for (a = 0; a < n; a++)
		for (b = 0; b < n; b++) {
			int ab = sign(zvrf_other_table_compare_func(&set[a], &set[b]));
			int ba = sign(zvrf_other_table_compare_func(&set[b], &set[a]));

			if (ab != -ba || ((a == b) != (ab == 0))) {
				if (antisym)
					fprintf(stderr,
						"  not antisymmetric: %u/%u/%u against %u/%u/%u\n",
						set[a].afi, set[a].safi, set[a].table_id,
						set[b].afi, set[b].safi, set[b].table_id);
				antisym = false;
			}
		}

	for (a = 0; a < n; a++)
		for (b = 0; b < n; b++) {
			if (zvrf_other_table_compare_func(&set[a], &set[b]) >= 0)
				continue;
			for (c = 0; c < n; c++) {
				if (zvrf_other_table_compare_func(&set[b], &set[c]) >= 0)
					continue;
				if (zvrf_other_table_compare_func(&set[a], &set[c]) < 0)
					continue;
				if (trans)
					fprintf(stderr,
						"  not transitive: %u < %u < %u but not %u < %u\n",
						set[a].table_id, set[b].table_id, set[c].table_id,
						set[a].table_id, set[c].table_id);
				trans = false;
			}
		}

	result("the comparison is antisymmetric", antisym);
	result("the comparison is transitive", trans);
}

int main(int argc, char **argv)
{
	check_sequence();
	check_permutations();
	check_order();

	return failed;
}
