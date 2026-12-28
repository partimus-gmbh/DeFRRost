// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Kernels and ends of the child that tests for flooded frames, planted at its
 * system calls: all it does goes through syscall(). For the unit program, which
 * wraps that function, and for the topotests, which load this in front of the C
 * library.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_ZEBRA_TC_MISS_PLANT_H
#define _TEST_ZEBRA_TC_MISS_PLANT_H

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/syscall.h>

struct plant {
	/* this system call fails with error, 0: none does */
	long call;
	int error;
	/* the child waits for ever, or ends, instead of its call of that number, 0: neither */
	unsigned int hangs_at;
	unsigned int ends_at;
	/* a kernel that takes the key and matches nothing with it, or everything */
	bool none_taken;
	bool all_taken;
	/* a kernel that answers the filter with the key with this errno, or takes it without the key */
	int refuses;
	bool ignores;
};

/* TCA_FLOWER_L2_MISS, for a header that is older */
#define PLANT_KEY 106

/* as the child's own code: no more than system calls */
#define PLANT_CODE __attribute__((no_sanitize("address"), no_sanitize("undefined")))

/* The place of the attribute in a message to tc, 0: it has none. */
PLANT_CODE static unsigned int plant_key_at(const uint8_t *data, unsigned int len)
{
	const struct nlmsghdr *n = (const void *)data;

	if (len < sizeof(*n) || n->nlmsg_type != RTM_NEWTFILTER)
		return 0;
	for (unsigned int at = NLMSG_LENGTH(sizeof(struct tcmsg)); at + 5 <= len; at += 4) {
		const struct nlattr *key = (const void *)&data[at];

		if (key->nla_type == PLANT_KEY && key->nla_len == 5 && data[at + 4] == 1)
			return at;
	}
	return 0;
}

typedef long (*plant_real)(long number, ...);

PLANT_CODE static long plant_syscall(const struct plant *plant, unsigned int *calls,
				     plant_real real, long number, long a, long b, long c, long d,
				     long e, long f)
{
	static bool refused;
	uint8_t copy[1024];
	long len;

	++*calls;
	while (plant->hangs_at == *calls)
		real(SYS_ppoll, 0, 0, 0, 0, 0);
	if (plant->ends_at == *calls)
		_exit(1);
	if (plant->call == number) {
		errno = plant->error;
		return -1;
	}
	if (number == SYS_recvfrom && refused) {
		struct nlmsghdr *n = (void *)b;

		refused = false;
		len = real(number, a, b, c, d, e, f);
		if (len >= (long)NLMSG_LENGTH(sizeof(struct nlmsgerr)) &&
		    n->nlmsg_type == NLMSG_ERROR)
			((struct nlmsgerr *)NLMSG_DATA(n))->error = -plant->refuses;
		return len;
	}
	if (number != SYS_sendto || c > (long)sizeof(copy))
		return real(number, a, b, c, d, e, f);

	for (long i = 0; i < c; i++)
		copy[i] = ((const uint8_t *)b)[i];
	/* the last octet of the address: 2 is known to the bridge, 3 is not */
	if (c == 60 && copy[12] == 0x88 && copy[13] == 0xb5) {
		if (plant->none_taken)
			copy[5] = 2;
		if (plant->all_taken)
			copy[5] = 3;
	} else if (plant->refuses || plant->ignores) {
		const unsigned int at = plant_key_at(copy, c);

		/* an attribute the kernel does not know */
		if (at && plant->ignores)
			copy[at + 2] = 250;
		refused = at && plant->refuses;
	}
	return real(number, a, (long)copy, c, d, e, f);
}

#endif /* _TEST_ZEBRA_TC_MISS_PLANT_H */
