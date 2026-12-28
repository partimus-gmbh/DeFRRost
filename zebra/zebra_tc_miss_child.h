// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The process that tests with frames whether the kernel tells tc of a flooded
 * frame: a child of zebra's by fork() without an exec, in a network namespace
 * of its own.
 *
 * zebra has threads, and only the one that forks lives on in the child: a lock
 * that another one held stays taken for ever, malloc's too. So all the child
 * needs is made before the fork, and behind it there are system calls alone and
 * the few functions of signal-safety(7) that zebra_tc_miss_child.c names. The
 * unit program test_zebra_tc_miss looks at the symbols of its object file.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_TC_MISS_CHILD_H
#define _ZEBRA_TC_MISS_CHILD_H

#include <zebra.h>

#include "zebra/zebra_tc_miss.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The child ends by itself behind so many seconds, whatever it waits for. */
#define ZEBRA_TC_MISS_CHILD_SECONDS 3

/* The kernel numbers devices from 1, and can make some of its own in a namespace. */
enum zebra_tc_miss_device {
	ZEBRA_TC_MISS_BRIDGE = 1001,
	/* the port the frames come in at, and the device behind it that sends them */
	ZEBRA_TC_MISS_IN,
	ZEBRA_TC_MISS_IN_FAR,
	/* the port with the filters, and the device behind it */
	ZEBRA_TC_MISS_OUT,
	ZEBRA_TC_MISS_OUT_FAR,
};

/* The steps, as a failed one is told: ZEBRA_TC_MISS_SAID_FAILED and the number. */
enum zebra_tc_miss_step {
	ZEBRA_TC_MISS_STEP_PARENT = 1,
	ZEBRA_TC_MISS_STEP_NAMESPACE,
	ZEBRA_TC_MISS_STEP_SOCKETS,
	ZEBRA_TC_MISS_STEP_FORWARDS,
	ZEBRA_TC_MISS_STEP_SEND,
	ZEBRA_TC_MISS_STEP_RECEIVE,
	ZEBRA_TC_MISS_STEP_COUNT,
	/* from here on: the message of the set-up at that place */
	ZEBRA_TC_MISS_STEP_MESSAGE = 16,
};

/* What the answer to a message of the set-up means. */
enum zebra_tc_miss_message_kind {
	ZEBRA_TC_MISS_MESSAGE_MUST,
	/* a kernel without IPv6 refuses it */
	ZEBRA_TC_MISS_MESSAGE_MAY,
	/* the filter with the key: a kernel that says it does not know it has answered the test */
	ZEBRA_TC_MISS_MESSAGE_KEY,
};

#define ZEBRA_TC_MISS_MESSAGES	24
#define ZEBRA_TC_MISS_FRAME_LEN 60

struct zebra_tc_miss_message {
	enum zebra_tc_miss_message_kind kind;
	/* in struct zebra_tc_miss_plan.data */
	uint16_t at;
	uint16_t len;
};

/* All the child needs, made before the fork. */
struct zebra_tc_miss_plan {
	/* the end of the pipe that takes the answer */
	int answer;
	pid_t parent;
	/* no descriptor from here on is open. Only asked where close_range() is missing */
	unsigned int close_below;

	struct zebra_tc_miss_message messages[ZEBRA_TC_MISS_MESSAGES];
	unsigned int message_count;
	/* the questions, all answered by one message */
	struct zebra_tc_miss_message ask_in;
	struct zebra_tc_miss_message ask_out;
	struct zebra_tc_miss_message ask_taken;
	struct zebra_tc_miss_message ask_left;
	unsigned int data_len;
	uint8_t data[8192] __attribute__((aligned(4)));

	/* an EtherType that is kept for experiments, so no other frame is counted */
	uint16_t protocol;
	uint8_t to_unknown[ZEBRA_TC_MISS_FRAME_LEN];
	uint8_t to_known[ZEBRA_TC_MISS_FRAME_LEN];
};

/* The child, behind the fork, with every signal blocked. Its answer is in the pipe. */
extern void zebra_tc_miss_child(const struct zebra_tc_miss_plan *plan) __attribute__((noreturn));

/* What the counts of the two filters say. */
extern uint8_t zebra_tc_miss_said_of(const struct zebra_tc_miss_counts *counts);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_TC_MISS_CHILD_H */
