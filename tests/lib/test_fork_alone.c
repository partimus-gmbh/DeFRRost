// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * The fork of the unit programs that go on in the child (fork_alone.h): it
 * is refused beside a thread, whether that one holds a mutex or not.
 */
#include <zebra.h>

#include <pthread.h>
#include <sys/wait.h>

#include "frr_pthread.h"

#include "tests/helpers/c/fork_alone.h"

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_barrier_t there;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

/* Until the process ends, or with a mutex that is free for one that waits at the barrier. */
static void *holds(void *ends)
{
	pthread_mutex_lock(&mutex);
	pthread_barrier_wait(&there);
	while (!ends)
		pause();
	pthread_mutex_unlock(&mutex);
	return NULL;
}

static void *holds_nothing(void *arg)
{
	pthread_barrier_wait(&there);
	while (true)
		pause();
	return NULL;
}

/* The child does its work and ends. */
static bool goes_on(void)
{
	int status;
	pid_t pid;

	pid = fork_alone();
	if (!pid) {
		pthread_mutex_lock(&mutex);
		_exit(7);
	}
	return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
	       WEXITSTATUS(status) == 7;
}

static void begins(pthread_t *thread, void *(*run)(void *arg), void *arg)
{
	assert(!pthread_create(thread, NULL, run, arg));
	pthread_barrier_wait(&there);
}

/* A process with a thread beside its main one: it is ended, and says which threads there are. */
static bool refused(void *(*run)(void *arg))
{
	char said[512] = "", *first;
	pthread_t thread;
	size_t len = 0;
	int status, to[2];
	ssize_t got;
	pid_t pid;

	/* a system that does not say which threads there are */
	if (!fork_alone_threads(NULL))
		return true;
	assert(!pipe(to));
	pid = fork_alone();
	assert(pid >= 0);
	if (!pid) {
		dup2(to[1], STDERR_FILENO);
		close(to[1]);
		begins(&thread, run, NULL);
		_exit(goes_on() ? 0 : 1);
	}
	close(to[1]);
	while ((got = read(to[0], said + len, sizeof(said) - 1 - len)) > 0)
		len += got;
	close(to[0]);
	assert(waitpid(pid, &status, 0) == pid);
	first = strstr(said, "  thread ");
	return WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT && first &&
	       strstr(first + 1, "  thread ");
}

/* The loop of a thread that has an event all the time. */
static void again(struct event *event)
{
	struct frr_pthread *busy = EVENT_ARG(event);

	event_add_event(busy->master, again, busy, 0, NULL);
}

static void nothing(struct event *event)
{
}

static bool loop_goes_on(void)
{
	struct frr_pthread *busy;
	bool ok = true;
	int status;
	pid_t pid;

	frr_pthread_init();
	busy = frr_pthread_new(NULL, "busy", "busy");
	assert(!frr_pthread_run(busy, NULL));
	frr_pthread_wait_running(busy);
	event_add_event(busy->master, again, busy, 0, NULL);
	for (int i = 0; ok && i < 500; i++) {
		pid = fork_beside(busy->master, 0);
		assert(pid >= 0);
		if (!pid) {
			/* a child that stands still ends too */
			alarm(20);
			event_add_event(busy->master, nothing, NULL, 0, NULL);
			_exit(7);
		}
		ok = waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
		     WEXITSTATUS(status) == 7;
	}
	frr_pthread_finish();
	return ok;
}

/* The second one of five says no, and the fourth one does not say anything. */
static bool says_yes(unsigned int i)
{
	if (i == 3)
		kill(getpid(), SIGKILL);
	return i != 1;
}

static bool each_is_asked(unsigned int beside)
{
	bool right[5] = {};

	each_in_a_child(5, beside, says_yes, right);
	return right[0] && !right[1] && right[2] && !right[3] && right[4];
}

int main(void)
{
	pthread_t thread;

	setvbuf(stdout, NULL, _IOLBF, 0);
	assert(!pthread_barrier_init(&there, NULL, 2));
	check("a process alone: the child goes on", goes_on());
	check("beside a thread that holds a mutex: refused", refused(holds));
	check("beside a thread that holds nothing now: refused", refused(holds_nothing));
	begins(&thread, holds, &thread);
	assert(!pthread_join(thread, NULL));
	check("a thread that has ended: the child goes on", goes_on());
	check("beside a busy event loop that stands: the child goes on", loop_goes_on());
	check("five children, one behind the other", each_is_asked(1));
	check("five children, two beside each other", each_is_asked(2));
	check("five children, all at once", each_is_asked(9));
	return failed;
}
