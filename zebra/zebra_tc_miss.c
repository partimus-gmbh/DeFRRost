// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Whether the kernel tells tc of a frame that the bridge floods because it does
 * not know its address: the state, without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/printfrr.h"

#include "zebra/zebra_tc_miss.h"

bool zebra_tc_miss_said_nothing(uint8_t said)
{
	return said == ZEBRA_TC_MISS_SAID_NOTHING || said >= ZEBRA_TC_MISS_SAID_NO_RIGHT;
}

static void miss_answer(struct zebra_tc_miss *miss, uint8_t said, enum zebra_tc_miss_config config)
{
	miss->said = said;
	miss->config = ZEBRA_TC_MISS_CONFIG_NOT_ASKED;
	miss->by = ZEBRA_TC_MISS_BY_FRAME;
	switch (said) {
	case ZEBRA_TC_MISS_SAID_RIGHT:
		miss->state = ZEBRA_TC_MISS_VERIFIED;
		return;
	case ZEBRA_TC_MISS_SAID_NONE_TAKEN:
	case ZEBRA_TC_MISS_SAID_ALL_TAKEN:
	case ZEBRA_TC_MISS_SAID_OTHERS_TAKEN:
		miss->state = ZEBRA_TC_MISS_BROKEN;
		return;
	case ZEBRA_TC_MISS_SAID_REFUSED:
	case ZEBRA_TC_MISS_SAID_NOT_SHOWN:
		miss->state = ZEBRA_TC_MISS_UNSUPPORTED;
		return;
	default:
		break;
	}
	/* the configuration can say that it does not work, and never that it does */
	miss->config = config;
	if (config == ZEBRA_TC_MISS_CONFIG_OFF) {
		miss->state = ZEBRA_TC_MISS_BROKEN;
		miss->by = ZEBRA_TC_MISS_BY_CONFIG;
		return;
	}
	miss->state = ZEBRA_TC_MISS_UNVERIFIED;
	miss->by = ZEBRA_TC_MISS_BY_NONE;
}

unsigned int zebra_tc_miss_step(struct zebra_tc_miss *miss, const struct zebra_tc_miss_event *event)
{
	switch (event->kind) {
	case ZEBRA_TC_MISS_SEGMENT:
		/* the answer to the one that is out is for this segment too */
		if (miss->testing)
			return 0;
		/* what frames have shown stays true for as long as the kernel runs */
		if (miss->by == ZEBRA_TC_MISS_BY_FRAME)
			return zebra_tc_miss_alarm(miss->state) ? ZEBRA_TC_MISS_DO_LOG : 0;
		miss->testing = true;
		if (miss->state == ZEBRA_TC_MISS_UNASKED)
			miss->state = ZEBRA_TC_MISS_CHECKING;
		return ZEBRA_TC_MISS_DO_TEST;
	case ZEBRA_TC_MISS_ENDED:
		if (!miss->testing)
			return 0;
		miss->testing = false;
		miss_answer(miss, event->said, event->config);
		miss->settled = miss->state == ZEBRA_TC_MISS_VERIFIED;
		return ZEBRA_TC_MISS_DO_LOOK |
		       (zebra_tc_miss_alarm(miss->state) ? ZEBRA_TC_MISS_DO_LOG : 0);
	case ZEBRA_TC_MISS_PASS:
		if (zebra_tc_miss_row_of(miss->state) != ZEBRA_TC_MISS_ROW_GOES)
			return 0;
		/* a port that could not be read says neither */
		if (event->left || event->whole)
			miss->settled = !event->left;
		return 0;
	}
	return 0;
}

enum zebra_tc_miss_row zebra_tc_miss_row_of(enum zebra_tc_miss_state state)
{
	switch (state) {
	case ZEBRA_TC_MISS_VERIFIED:
		return ZEBRA_TC_MISS_ROW_WANTED;
	case ZEBRA_TC_MISS_UNASKED:
	case ZEBRA_TC_MISS_CHECKING:
		return ZEBRA_TC_MISS_ROW_KEPT;
	case ZEBRA_TC_MISS_BROKEN:
	case ZEBRA_TC_MISS_UNSUPPORTED:
	case ZEBRA_TC_MISS_UNVERIFIED:
		break;
	}
	return ZEBRA_TC_MISS_ROW_GOES;
}

bool zebra_tc_miss_alarm(enum zebra_tc_miss_state state)
{
	return zebra_tc_miss_row_of(state) == ZEBRA_TC_MISS_ROW_GOES;
}

enum zebra_tc_miss_config zebra_tc_miss_config_read(enum zebra_tc_miss_config now,
						    const char *text, size_t len)
{
	static const char on[] = ZEBRA_TC_MISS_OPTION "=y";
	static const char off[] = "# " ZEBRA_TC_MISS_OPTION " is not set";
	const char *line = text, *end = text + len;

	if (now == ZEBRA_TC_MISS_CONFIG_NOT_ASKED || now == ZEBRA_TC_MISS_CONFIG_UNREADABLE)
		now = ZEBRA_TC_MISS_CONFIG_SILENT;
	while (line < end) {
		const char *stop = memchr(line, '\n', end - line);
		size_t size = (stop ? stop : end) - line;

		if (size == sizeof(on) - 1 && !memcmp(line, on, size))
			now = ZEBRA_TC_MISS_CONFIG_ON;
		else if (size == sizeof(off) - 1 && !memcmp(line, off, size))
			now = ZEBRA_TC_MISS_CONFIG_OFF;
		line += size + 1;
	}
	return now;
}

const char *zebra_tc_miss_state2str(enum zebra_tc_miss_state state)
{
	switch (state) {
	case ZEBRA_TC_MISS_UNASKED:
	case ZEBRA_TC_MISS_CHECKING:
		return "checking";
	case ZEBRA_TC_MISS_VERIFIED:
		return "verified";
	case ZEBRA_TC_MISS_BROKEN:
		return "broken";
	case ZEBRA_TC_MISS_UNSUPPORTED:
		return "unsupported";
	case ZEBRA_TC_MISS_UNVERIFIED:
		return "unverified";
	}
	return "unverified";
}

const char *zebra_tc_miss_by2str(enum zebra_tc_miss_by by)
{
	switch (by) {
	case ZEBRA_TC_MISS_BY_NONE:
		return "none";
	case ZEBRA_TC_MISS_BY_FRAME:
		return "frame";
	case ZEBRA_TC_MISS_BY_CONFIG:
		return "kernelConfiguration";
	}
	return "none";
}

static const char *miss_config_text(enum zebra_tc_miss_config config)
{
	switch (config) {
	case ZEBRA_TC_MISS_CONFIG_NOT_ASKED:
	case ZEBRA_TC_MISS_CONFIG_UNREADABLE:
		return "the kernel's configuration cannot be read";
	case ZEBRA_TC_MISS_CONFIG_SILENT:
		return "the kernel's configuration does not name " ZEBRA_TC_MISS_OPTION;
	case ZEBRA_TC_MISS_CONFIG_ON:
		return ZEBRA_TC_MISS_OPTION " is on, but nothing was tried";
	case ZEBRA_TC_MISS_CONFIG_OFF:
		return "the kernel is built without " ZEBRA_TC_MISS_OPTION;
	}
	return "";
}

const char *zebra_tc_miss_reason(const struct zebra_tc_miss *miss, char *buf, size_t len)
{
	const char *why = NULL;

	if (miss->state == ZEBRA_TC_MISS_UNASKED || miss->state == ZEBRA_TC_MISS_CHECKING) {
		strlcpy(buf, "the test of the kernel has not ended", len);
		return buf;
	}
	switch (miss->said) {
	case ZEBRA_TC_MISS_SAID_RIGHT:
		why = "the kernel tells a flooded frame from others";
		break;
	case ZEBRA_TC_MISS_SAID_NONE_TAKEN:
		why = "the kernel takes the filter for flooded frames and matches none, as one built without " ZEBRA_TC_MISS_OPTION
		      " does";
		break;
	case ZEBRA_TC_MISS_SAID_ALL_TAKEN:
		why = "the kernel's filter for flooded frames matches every frame";
		break;
	case ZEBRA_TC_MISS_SAID_OTHERS_TAKEN:
		why = "the kernel's filter for flooded frames matches others than those";
		break;
	case ZEBRA_TC_MISS_SAID_REFUSED:
		why = "the kernel refuses a filter for flooded frames";
		break;
	case ZEBRA_TC_MISS_SAID_NOT_SHOWN:
		why = "the kernel does not know filters for flooded frames (Linux 6.5 and later do)";
		break;
	default:
		break;
	}
	if (why) {
		strlcpy(buf, why, len);
		return buf;
	}
	why = miss_config_text(miss->config);
	if (miss->said == ZEBRA_TC_MISS_SAID_NO_RIGHT)
		snprintfrr(buf, len, "zebra may not make a network namespace for the test, %s",
			   why);
	else if (miss->said == ZEBRA_TC_MISS_SAID_NOT_STARTED)
		snprintfrr(buf, len, "the test could not be started, %s", why);
	else if (miss->said >= ZEBRA_TC_MISS_SAID_FAILED)
		snprintfrr(buf, len, "step %u of the test failed, %s",
			   miss->said - ZEBRA_TC_MISS_SAID_FAILED, why);
	else
		snprintfrr(buf, len, "the test did not answer, %s", why);
	return buf;
}
