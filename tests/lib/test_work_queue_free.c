// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A work queue that ends with work in it (work_queue_free_and_null()): each
 * item is given back once, in the order they were added, one that comes on
 * the way too. The time follows the number of items: a daemon that stops, or
 * drops a neighbor with a full table, has some hundred thousand.
 */

#include <zebra.h>

#include <time.h>

#include "frrevent.h"
#include "workqueue.h"

#define ITEMS	    400000
#define CPU_SECONDS 10

static int fail;
static uintptr_t given_back;
static bool in_order;
static bool adds_one;

static void result(const char *name, bool ok)
{
	printf("work queue free: %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		fail = 1;
}

static wq_item_status never(struct work_queue *wq, void *data)
{
	return WQ_SUCCESS;
}

static void give_back(struct work_queue *wq, void *data)
{
	given_back++;
	if ((uintptr_t)data != given_back)
		in_order = false;
	if (adds_one) {
		adds_one = false;
		work_queue_add(wq, (void *)(uintptr_t)(work_queue_item_count(wq) + given_back));
	}
}

static struct work_queue *queue_of(struct event_loop *loop, uintptr_t items)
{
	struct work_queue *wq = work_queue_new(loop, "test");

	wq->spec.workfunc = never;
	wq->spec.del_item_data = give_back;
	for (uintptr_t i = 1; i <= items; i++)
		work_queue_add(wq, (void *)i);
	given_back = 0;
	in_order = true;
	return wq;
}

int main(int argc, char **argv)
{
	struct event_loop *loop = event_master_create(NULL);
	struct work_queue *wq;
	clock_t start;

	setvbuf(stdout, NULL, _IOLBF, 0);

	wq = queue_of(loop, 0);
	work_queue_free_and_null(&wq);
	result("one without work", !wq && !given_back);

	wq = queue_of(loop, 3);
	work_queue_free_and_null(&wq);
	result("each item once, the first one first", !wq && given_back == 3 && in_order);

	wq = queue_of(loop, 3);
	adds_one = true;
	work_queue_free_and_null(&wq);
	result("an item that comes on the way", !wq && given_back == 4 && in_order);

	wq = queue_of(loop, ITEMS);
	start = clock();
	work_queue_free_and_null(&wq);
	result("the work of a full table in a short time",
	       given_back == ITEMS && clock() - start < CPU_SECONDS * CLOCKS_PER_SEC);

	event_master_free(loop);
	return fail;
}
