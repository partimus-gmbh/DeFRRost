// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * fork() for a unit program that goes on in the child, without exec().
 *
 * The child has the memory of all threads and runs the calling one alone. A
 * mutex that another thread held at that moment is never released there: the
 * child waits for it for ever, in one run of many. The event loops, the
 * connections and the keepalives of the daemons all have such a mutex.
 *
 * So the program has to be alone. fork_alone() ends it when another thread is
 * there, whatever that one does, so the first run shows it. A program that forks
 *
 * - forks before it starts what it tests, or
 * - knows its threads, and uses fork_beside(): one that runs an event loop
 *   stands in an event of that loop meanwhile, where it holds nothing. For a
 *   bgpd model_process_fork() does it, or
 * - uses fork() with exec() at once, and the new process begins from the start.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FORK_ALONE_H
#define _FORK_ALONE_H

#include <dirent.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "frrevent.h"
#include "printfrr.h"

/*
 * Print the names of all threads. Returns how many there are, 0 where the system does not say it.
 * The one that frees what RCU keeps has no mutex, it is not counted.
 */
static inline unsigned int fork_alone_threads(FILE *out)
{
	unsigned int count = 0;
	struct dirent *entry;
	char path[300], name[64];
	FILE *comm;
	DIR *dir;

	dir = opendir("/proc/self/task");
	if (!dir)
		return 0;
	while ((entry = readdir(dir))) {
		if (entry->d_name[0] == '.')
			continue;
		snprintfrr(path, sizeof(path), "/proc/self/task/%s/comm", entry->d_name);
		comm = fopen(path, "r");
		if (!comm)
			continue;
		if (fgets(name, sizeof(name), comm) && strcmp(name, "RCU sweeper\n")) {
			count++;
			if (out)
				fprintf(out, "  thread %s: %s", entry->d_name, name);
		}
		fclose(comm);
	}
	closedir(dir);
	return count;
}

/* A fork beside no more than so many threads, the calling one among them. */
static inline pid_t fork_with(unsigned int threads)
{
	/* one that was joined can be listed for a moment more */
	for (int i = 0; i < 100 && fork_alone_threads(NULL) > threads; i++)
		usleep(1000);
	if (fork_alone_threads(NULL) > threads) {
		fprintf(stderr, "fork_alone: a child would wait for ever for what these hold:\n");
		fork_alone_threads(stderr);
		abort();
	}
	return fork();
}

static inline pid_t fork_alone(void)
{
	return fork_with(1);
}

/* The thread waits here twice: until it is where the fork can be, and until the fork is over. */
static inline void fork_stands(struct event *event)
{
	pthread_barrier_t *stands = EVENT_ARG(event);

	pthread_barrier_wait(stands);
	pthread_barrier_wait(stands);
}

/*
 * loop is that of a thread that is not there in the child. It holds nothing there. waiting is the
 * number of others that hold nothing either, as the caller has the one mutex that they take.
 */
static inline pid_t fork_beside(struct event_loop *loop, unsigned int waiting)
{
	pthread_barrier_t stands;
	pid_t pid;

	if (pthread_barrier_init(&stands, NULL, 2))
		return -1;
	event_add_event(loop, fork_stands, &stands, 0, NULL);
	pthread_barrier_wait(&stands);
	pid = fork_with(2 + waiting);
	if (pid) {
		pthread_barrier_wait(&stands);
		pthread_barrier_destroy(&stands);
	}
	return pid;
}

/*
 * run(i) for each i below count, in a child of its own, so many beside each other. right[i]: it
 * returned true. What a child prints is out when it has ended, in the order of the ends. The
 * caller has no other children.
 */
static inline void each_in_a_child(unsigned int count, unsigned int beside,
				   bool (*run)(unsigned int i), bool right[])
{
	pid_t *pids = calloc(count, sizeof(*pids)), pid;
	unsigned int begun = 0, ended = 0;
	int status;

	assert(pids);
	while (ended < count) {
		if (begun < count && begun - ended < beside) {
			fflush(NULL);
			pid = fork_alone();
			assert(pid >= 0);
			if (!pid) {
				status = run(begun) ? 0 : 1;
				fflush(NULL);
				_exit(status);
			}
			pids[begun++] = pid;
			continue;
		}
		pid = wait(&status);
		assert(pid > 0);
		for (unsigned int i = 0; i < begun; i++)
			if (pids[i] == pid) {
				right[i] = WIFEXITED(status) && !WEXITSTATUS(status);
				ended++;
			}
	}
	free(pids);
}

#endif /* _FORK_ALONE_H */
