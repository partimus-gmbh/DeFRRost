// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The label chunks of zebra's label manager (zebra/label_manager.c): the
 * chunks it gives, dynamic ones inside the dynamic block and specific ones
 * at their base, against the chunks clients hold. After every step no two
 * chunks the clients hold overlap.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/command.h"
#include "zebra/zapi_msg.h"
#include "zebra/label_manager.h"

extern struct label_manager lbl_mgr;

/* what the label manager needs of zebra, and nothing of it is used here */
DEFINE_KOOH(zserv_client_close, (struct zserv *client), (client));
unsigned long zebra_debug_packet;

struct zserv *zserv_find_client_session(uint8_t proto, unsigned short instance, uint32_t session_id)
{
	return NULL;
}

int zsend_label_manager_connect_response(struct zserv *client, vrf_id_t vrf_id,
					 unsigned short result)
{
	return 0;
}

int zsend_assign_label_chunk_response(struct zserv *client, vrf_id_t vrf_id,
				      struct label_manager_chunk *lmc)
{
	return 0;
}

/* the client of every chunk */
#define PROTO	 10
#define INSTANCE 1

static int failed;

/* the first step of the case that broke the rule, 0 while none did */
static int broken_step;
static int step;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* No two chunks of the label manager overlap. */
static bool no_overlap(void)
{
	struct listnode *n1, *n2;
	struct label_manager_chunk *a, *b;

	for (ALL_LIST_ELEMENTS_RO(lbl_mgr.lc_list, n1, a)) {
		for (n2 = listnextnode(n1); n2; n2 = listnextnode(n2)) {
			b = listgetdata(n2);
			if (a->start <= b->end && b->start <= a->end) {
				fprintf(stderr, "  chunks [%u-%u] and [%u-%u] overlap\n", a->start,
					a->end, b->start, b->end);
				return false;
			}
		}
	}
	return true;
}

/* After each step: no overlap. The first step that breaks it is kept. */
static void after_step(void)
{
	step++;
	if (!broken_step && !no_overlap())
		broken_step = step;
}

static void reset(void)
{
	list_delete_all_node(lbl_mgr.lc_list);
	lm_dynamic_block_set(MPLS_LABEL_UNRESERVED_MIN, MPLS_LABEL_MAX);
	broken_step = 0;
	step = 0;
}

static void block(uint32_t start, uint32_t end)
{
	lm_dynamic_block_set(start, end);
	after_step();
}

/* A specific chunk [base, base + size - 1]: whether it was given. */
static bool specific(uint32_t base, uint32_t size)
{
	struct label_manager_chunk *lmc;

	lmc = assign_label_chunk(PROTO, INSTANCE, 0, 1, size, base);
	after_step();
	return lmc && lmc->start == base && lmc->end == base + size - 1;
}

/*
 * A dynamic chunk of size labels: it must be [start, start + size - 1],
 * or none with start 0.
 */
static bool dynamic_chunk(uint32_t size, uint32_t start)
{
	struct label_manager_chunk *lmc;

	lmc = assign_label_chunk(PROTO, INSTANCE, 0, 1, size, MPLS_LABEL_BASE_ANY);
	after_step();
	if (!start) {
		if (lmc)
			fprintf(stderr, "  a dynamic chunk of %u: [%u-%u], none wanted\n", size,
				lmc->start, lmc->end);
		return lmc == NULL;
	}
	if (!lmc) {
		fprintf(stderr, "  a dynamic chunk of %u: none, [%u-%u] wanted\n", size, start,
			start + size - 1);
		return false;
	}
	if (lmc->start != start || lmc->end != start + size - 1) {
		fprintf(stderr, "  a dynamic chunk of %u: [%u-%u], [%u-%u] wanted\n", size,
			lmc->start, lmc->end, start, start + size - 1);
		return false;
	}
	return true;
}

static bool release(uint32_t start, uint32_t end)
{
	int ret = release_label_chunk(PROTO, INSTANCE, 0, start, end);

	after_step();
	return ret == 0;
}

/* The case held: its own checks and no overlap after any step. */
static void done(const char *name, bool ok)
{
	if (broken_step)
		fprintf(stderr, "  overlap after step %d\n", broken_step);
	check(name, ok && !broken_step);
}

int main(int argc, char **argv)
{
	bool ok;

	qobj_init();
	cmd_init(1);
	label_manager_init();

	/*
	 * Two specific chunks, a dynamic block over the first, and two
	 * dynamic chunks: the first fits the hole up to the block's end
	 * exactly, the second finds no room.
	 */
	reset();
	ok = specific(100, 10) && specific(300, 10);
	block(100, 119);
	ok = ok && dynamic_chunk(10, 110) && dynamic_chunk(10, 0);
	done("a block over a held chunk: the hole after it once, then no room", ok);

	/* a chunk across the lower end of the block */
	reset();
	ok = specific(95, 10);
	block(100, 119);
	ok = ok && dynamic_chunk(10, 105) && dynamic_chunk(5, 115) && dynamic_chunk(1, 0);
	done("a chunk across the lower end of the block", ok);

	/* a chunk across the upper end of the block */
	reset();
	ok = specific(115, 10);
	block(100, 119);
	ok = ok && dynamic_chunk(10, 100) && dynamic_chunk(5, 110) && dynamic_chunk(1, 0);
	done("a chunk across the upper end of the block", ok);

	/* chunks across both ends: the room between them only */
	reset();
	ok = specific(95, 8) && specific(118, 8);
	block(100, 119);
	ok = ok && dynamic_chunk(15, 103) && dynamic_chunk(1, 0);
	done("chunks across both ends of the block", ok);

	/* a block of one label */
	reset();
	block(200, 200);
	ok = dynamic_chunk(1, 200) && dynamic_chunk(1, 0);
	done("a block of one label", ok);

	/* a block filled by one chunk */
	reset();
	block(100, 109);
	ok = dynamic_chunk(11, 0) && dynamic_chunk(10, 100) && dynamic_chunk(1, 0);
	done("a full block", ok);

	/* exact fits at both ends of the block */
	reset();
	ok = specific(110, 10);
	block(100, 119);
	ok = ok && dynamic_chunk(10, 100) && dynamic_chunk(1, 0);
	done("an exact fit at the lower end of the block", ok);

	reset();
	ok = specific(100, 10);
	block(100, 119);
	ok = ok && dynamic_chunk(10, 110) && dynamic_chunk(1, 0);
	done("an exact fit at the upper end of the block", ok);

	/* a release in the middle: its room is given again, once */
	reset();
	block(100, 129);
	ok = dynamic_chunk(10, 100) && dynamic_chunk(10, 110) && dynamic_chunk(10, 120);
	ok = ok && release(110, 119) && dynamic_chunk(5, 110) && dynamic_chunk(5, 115) &&
	     dynamic_chunk(1, 0);
	done("a release in the middle of the block", ok);

	/*
	 * A dynamic chunk given after a higher specific chunk: a specific
	 * chunk over it is refused.
	 */
	reset();
	ok = specific(100, 10) && specific(300, 10);
	block(100, 119);
	ok = ok && dynamic_chunk(10, 110);
	block(MPLS_LABEL_UNRESERVED_MIN, MPLS_LABEL_MAX);
	ok = ok && !specific(112, 4) && specific(120, 4);
	done("a specific chunk over a dynamic one given after a higher chunk is refused", ok);

	/* a specific chunk over a held one, from either side, is refused */
	reset();
	ok = specific(200, 10) && !specific(195, 10) && !specific(205, 10) && !specific(202, 2) &&
	     specific(210, 5) && specific(190, 10);
	done("a specific chunk over a held one is refused", ok);

	label_manager_terminate();
	hook_call(zserv_client_close, NULL);
	return failed;
}
