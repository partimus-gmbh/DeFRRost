// SPDX-License-Identifier: ISC
/*
 * RCU external-thread registration / teardown tests
 *
 * Copyright (C) 2026 ATCorp
 * Jafar Al-Gharaibeh
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <time.h>

#include "frrcu.h"
#include "seqlock.h"
#include "printfrr.h"

#define NWORKERS 8

enum worker_mode {
	/* Tokio-style: explicit unprepare(NULL), including a second call */
	MODE_EXPLICIT_UNPREPARE,
	/* rely on pthread_key destructor at thread exit */
	MODE_DESTRUCTOR,
};

struct worker_arg {
	enum worker_mode mode;
	int id;
};

static void *worker(void *arg)
{
	struct worker_arg *wa = arg;
	struct rcu_thread *rt;
	struct rcu_local_state st;

	rt = rcu_thread_new(NULL);
	assert(rt);
	rcu_thread_start(rt);

	/* rcu_thread_new(NULL) must leave the thread holding an epoch */
	st = rcu_local_state();
	assert(st.seq_local & SEQLOCK_HELD);

	rcu_assert_read_locked();
	rcu_read_lock();
	rcu_assert_read_locked();
	rcu_read_unlock();
	rcu_assert_read_locked();

	if (wa->mode == MODE_EXPLICIT_UNPREPARE) {
		rcu_thread_unprepare(NULL);
		/* second call must be a no-op (no abort / double-free) */
		rcu_thread_unprepare(NULL);
	}

	return NULL;
}

static void run_workers(enum worker_mode mode, const char *label)
{
	pthread_t thr[NWORKERS];
	struct worker_arg args[NWORKERS];
	int i, err;

	printfrr("rcu: %s (%d workers)...\n", label, NWORKERS);

	for (i = 0; i < NWORKERS; i++) {
		args[i].mode = mode;
		args[i].id = i;
		err = pthread_create(&thr[i], NULL, worker, &args[i]);
		assert(err == 0);
	}

	for (i = 0; i < NWORKERS; i++) {
		err = pthread_join(thr[i], NULL);
		assert(err == 0);
	}
}

/*
 * A new FRR thread holds its parent's epoch from rcu_thread_prepare() on.
 * The sweeper waits on the parent while the parent starts the child: the
 * deferred call must still wait for the child.
 */
static struct handoff {
	struct rcu_head rcu_head;
} handoff;

static pthread_mutex_t handoff_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t handoff_cond = PTHREAD_COND_INITIALIZER;
static bool handoff_registered, handoff_queued, handoff_ran;
static atomic_bool handoff_child_holds;
static atomic_bool handoff_ran_early;

static void handoff_signal(bool *what)
{
	pthread_mutex_lock(&handoff_mtx);
	*what = true;
	pthread_cond_broadcast(&handoff_cond);
	pthread_mutex_unlock(&handoff_mtx);
}

/* Wait until *what or for ms milliseconds, whichever comes first. */
static bool handoff_wait(bool *what, long ms)
{
	struct timespec until;
	bool ret;

	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_sec += ms / 1000;
	until.tv_nsec += (ms % 1000) * 1000000;
	if (until.tv_nsec >= 1000000000) {
		until.tv_sec++;
		until.tv_nsec -= 1000000000;
	}
	pthread_mutex_lock(&handoff_mtx);
	while (!*what && pthread_cond_timedwait(&handoff_cond, &handoff_mtx, &until) == 0)
		;
	ret = *what;
	pthread_mutex_unlock(&handoff_mtx);
	return ret;
}

static void handoff_cb(struct handoff *h)
{
	if (atomic_load(&handoff_child_holds))
		atomic_store(&handoff_ran_early, true);
	handoff_signal(&handoff_ran);
}

static void *handoff_child(void *arg)
{
	rcu_thread_start(arg);

	/* hold the inherited epoch while the deferred call could run */
	handoff_wait(&handoff_ran, 500);
	atomic_store(&handoff_child_holds, false);
	rcu_read_unlock();
	return NULL;
}

static void *handoff_parent(void *arg)
{
	struct rcu_thread *rt = rcu_thread_new(NULL);
	struct timespec settle = { .tv_nsec = 50 * 1000 * 1000 };
	pthread_t child;
	int err;

	rcu_thread_start(rt);
	handoff_signal(&handoff_registered);
	assert(handoff_wait(&handoff_queued, 5000));

	/* let the sweeper get to waiting on this thread */
	nanosleep(&settle, NULL);

	rt = rcu_thread_prepare();
	atomic_store(&handoff_child_holds, true);
	err = pthread_create(&child, NULL, handoff_child, rt);
	assert(err == 0);
	rcu_read_unlock();

	err = pthread_join(child, NULL);
	assert(err == 0);
	return NULL;
}

static void test_epoch_handoff(void)
{
	pthread_t parent;
	int err;

	printfrr("rcu: a child thread holds its parent's epoch...\n");

	err = pthread_create(&parent, NULL, handoff_parent, NULL);
	assert(err == 0);
	assert(handoff_wait(&handoff_registered, 5000));

	rcu_call(handoff_cb, &handoff, rcu_head);
	rcu_read_unlock();
	handoff_signal(&handoff_queued);

	err = pthread_join(parent, NULL);
	assert(err == 0);
	rcu_read_lock();

	assert(handoff_wait(&handoff_ran, 5000));
	assert(!atomic_load(&handoff_ran_early));
}

static void test_prepare_failed_create(void)
{
	struct rcu_thread *rt;

	printfrr("rcu: prepare + unprepare without start...\n");

	/* main thread is RCU-held from rcu_preinit() */
	rcu_assert_read_locked();
	rt = rcu_thread_prepare();
	assert(rt);
	/* simulate pthread_create() failure */
	rcu_thread_unprepare(rt);
}

int main(int argc, char **argv)
{
	struct rcu_stats stats;

	test_prepare_failed_create();
	test_epoch_handoff();
	run_workers(MODE_EXPLICIT_UNPREPARE, "explicit unprepare(NULL)");
	run_workers(MODE_DESTRUCTOR, "destructor cleanup");

	/* all external threads gone; shutdown must see only main */
	rcu_stats(&stats);
	assert(stats.rcu_active);
	assert(stats.holding >= 1);

	printfrr("rcu: rcu_shutdown...\n");
	rcu_shutdown();

	printfrr("rcu: OK\n");
	return 0;
}
