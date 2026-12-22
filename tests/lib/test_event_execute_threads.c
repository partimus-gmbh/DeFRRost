// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * event_execute() in the pthread that owns an event loop while another one
 * schedules events on the loop: both take events from the loop's cache of
 * unused events and give them back to it. Every event is freed with the loop,
 * and the count of active events of each function is back at zero. A cache
 * that two threads change at once loses events, or its list is broken.
 */

#include <zebra.h>
#include <pthread.h>

#include "frrevent.h"
#include "memory.h"

#define ROUNDS 20
#define EVENTS 100000

static struct event_loop *master;
static uint32_t executed, scheduled;

static void execute_cb(struct event *event)
{
	executed++;
}

static void schedule_cb(struct event *event)
{
	scheduled++;
}

static void *scheduler(void *arg)
{
	for (int i = 0; i < EVENTS; i++)
		event_add_event(master, schedule_cb, NULL, i, NULL);
	return NULL;
}

static int events_left_walk(void *arg, struct memgroup *mg, struct memtype *mt)
{
	if (mt && !strcmp(mt->name, "Thread"))
		*(size_t *)arg = mt->n_alloc;
	return 0;
}

static size_t events_left(void)
{
	size_t n = 0;

	qmem_walk(events_left_walk, &n);
	return n;
}

/* One round; returns the events that are left behind. */
static size_t round_run(void)
{
	pthread_t thread;
	struct event event;
	uint32_t want = 0;

	master = event_master_create(NULL);
	executed = scheduled = 0;
	if (pthread_create(&thread, NULL, scheduler, NULL))
		abort();
	while (scheduled < EVENTS) {
		event_execute(master, execute_cb, NULL, 0, NULL);
		want++;
		if (event_fetch(master, &event))
			event_call(&event);
	}
	pthread_join(thread, NULL);
	event_master_free(master);
	if (executed != want || scheduled != EVENTS)
		abort();
	return events_left();
}

int main(void)
{
	size_t left = 0;

	setvbuf(stdout, NULL, _IONBF, 0);
	for (int i = 0; i < ROUNDS && !left; i++)
		left = round_run();
	printf("events of two threads: %s\n", left ? "failed" : "OK");
	if (left)
		printf("  %zu events left behind\n", left);
	return !!left;
}
