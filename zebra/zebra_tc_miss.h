// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Whether the kernel tells tc of a frame that the bridge floods because it does
 * not know its address (flower's key l2_miss), decided without I/O from what a
 * test with frames said and from the kernel's configuration.
 *
 * A kernel can take the key, show it in a dump and never match it (built without
 * CONFIG_NET_TC_SKB_EXT), and one that does not know it takes the filter without
 * it, which then matches every frame. So a filter with it is written once a test
 * saw it work, and in no other case.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_TC_MISS_H
#define _ZEBRA_TC_MISS_H

#include <zebra.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The option without which the key never matches. */
#define ZEBRA_TC_MISS_OPTION "CONFIG_NET_TC_SKB_EXT"

/* The frames of the test to each of its two addresses. */
#define ZEBRA_TC_MISS_FRAMES 3

/* What the test says, one octet. */
enum zebra_tc_miss_said {
	/* it ended, or its time did, without a word */
	ZEBRA_TC_MISS_SAID_NOTHING,
	/* the filter took each frame to the unknown address and none to the known one */
	ZEBRA_TC_MISS_SAID_RIGHT,
	/* the filter was shown with its key: it took none of the frames, all, or others */
	ZEBRA_TC_MISS_SAID_NONE_TAKEN,
	ZEBRA_TC_MISS_SAID_ALL_TAKEN,
	ZEBRA_TC_MISS_SAID_OTHERS_TAKEN,
	/* the kernel took a filter without the key, and refused the one with it */
	ZEBRA_TC_MISS_SAID_REFUSED,
	/* it took that one too, and does not show the key */
	ZEBRA_TC_MISS_SAID_NOT_SHOWN,
	/* no right to a network namespace */
	ZEBRA_TC_MISS_SAID_NO_RIGHT,
	/* zebra could not start it, or its process has no way to close what is zebra's */
	ZEBRA_TC_MISS_SAID_NOT_STARTED,
	/* from here on: the step of the set-up that failed */
	ZEBRA_TC_MISS_SAID_FAILED = 0x40,
	ZEBRA_TC_MISS_SAID_MAX = UINT8_MAX,
};

/* The frames two filters counted: the one with the key, and one for all it left. */
struct zebra_tc_miss_counts {
	uint32_t unknown_taken;
	uint32_t unknown_left;
	uint32_t known_taken;
	uint32_t known_left;
};

/* What the kernel's configuration says of the option. */
enum zebra_tc_miss_config {
	/* nobody asked it: a test with frames had the word */
	ZEBRA_TC_MISS_CONFIG_NOT_ASKED,
	ZEBRA_TC_MISS_CONFIG_UNREADABLE,
	/* it was read and does not name the option */
	ZEBRA_TC_MISS_CONFIG_SILENT,
	ZEBRA_TC_MISS_CONFIG_ON,
	ZEBRA_TC_MISS_CONFIG_OFF,
};

enum zebra_tc_miss_state {
	/* no all-active segment has come yet */
	ZEBRA_TC_MISS_UNASKED,
	/* the first test runs */
	ZEBRA_TC_MISS_CHECKING,
	ZEBRA_TC_MISS_VERIFIED,
	ZEBRA_TC_MISS_BROKEN,
	ZEBRA_TC_MISS_UNSUPPORTED,
	/* no test ran, and the configuration does not say that it cannot work */
	ZEBRA_TC_MISS_UNVERIFIED,
};

/* What the state was found by. */
enum zebra_tc_miss_by {
	ZEBRA_TC_MISS_BY_NONE,
	ZEBRA_TC_MISS_BY_FRAME,
	ZEBRA_TC_MISS_BY_CONFIG,
};

/* What becomes of the filter with the key at the port of a segment. */
enum zebra_tc_miss_row {
	/* one that is there stays, none is written: nobody knows yet */
	ZEBRA_TC_MISS_ROW_KEPT,
	/* it is written where it is not there */
	ZEBRA_TC_MISS_ROW_WANTED,
	/* one that is there goes */
	ZEBRA_TC_MISS_ROW_GOES,
};

struct zebra_tc_miss {
	enum zebra_tc_miss_state state;
	enum zebra_tc_miss_by by;
	/* what the last test that ended said, and the configuration behind it */
	uint8_t said;
	enum zebra_tc_miss_config config;
	/* a test is out. The state stays that of the one before until it has ended */
	bool testing;
	/*
	 * No port has a filter of an earlier zebra that this state does not want: a
	 * pass that began behind the answer read every port and showed that.
	 */
	bool settled;
};

enum zebra_tc_miss_event_kind {
	/* an all-active segment that was not there before */
	ZEBRA_TC_MISS_SEGMENT,
	/* the test has ended: said and config */
	ZEBRA_TC_MISS_ENDED,
	/* a pass over the ports that began behind the last answer has ended: left and whole */
	ZEBRA_TC_MISS_PASS,
};

struct zebra_tc_miss_event {
	enum zebra_tc_miss_event_kind kind;
	uint8_t said;
	enum zebra_tc_miss_config config;
	/* a port showed such a filter */
	bool left;
	/* every port that can have one was read */
	bool whole;
};

/* What the caller does about an event, bits. */
#define ZEBRA_TC_MISS_DO_TEST (1 << 0)
/* a line for the log: of the answer, or of the segment that has come */
#define ZEBRA_TC_MISS_DO_LOG (1 << 1)
/* the ports are looked at: what is wanted there is another thing now */
#define ZEBRA_TC_MISS_DO_LOOK (1 << 2)

extern unsigned int zebra_tc_miss_step(struct zebra_tc_miss *miss,
				       const struct zebra_tc_miss_event *event);

/* No test with frames gave this word, so the configuration is asked. */
extern bool zebra_tc_miss_said_nothing(uint8_t said);

extern enum zebra_tc_miss_row zebra_tc_miss_row_of(enum zebra_tc_miss_state state);

/* An operator has to know of it: a flooded frame is not filtered, or nobody knows. */
extern bool zebra_tc_miss_alarm(enum zebra_tc_miss_state state);

/*
 * What a piece of a configuration in the kernel's own form says. The pieces come
 * in their order, and none is cut within a line. now is what those before said.
 */
extern enum zebra_tc_miss_config zebra_tc_miss_config_read(enum zebra_tc_miss_config now,
							   const char *text, size_t len);

extern const char *zebra_tc_miss_state2str(enum zebra_tc_miss_state state);
/* As the JSON has it. */
extern const char *zebra_tc_miss_by2str(enum zebra_tc_miss_by by);
/* Why the state is what it is, for an operator. */
extern const char *zebra_tc_miss_reason(const struct zebra_tc_miss *miss, char *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_TC_MISS_H */
