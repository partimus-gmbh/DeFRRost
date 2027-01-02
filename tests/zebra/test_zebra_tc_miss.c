// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra makes of the test for frames that the bridge floods
 * (zebra/zebra_tc_miss.c), and of the frames that were counted in it
 * (zebra/zebra_tc_miss_child.c): every count, every word with every
 * configuration, and every order of what can happen.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/printfrr.h"

#include "zebra/zebra_tc_miss.h"
#include "zebra/zebra_tc_miss_child.h"

static int failed;
/* the first one that is wrong */
static char red[400];

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok && red[0])
		printf("  %s\n", red);
	red[0] = '\0';
	if (!ok)
		failed = 1;
}

/* The first of them that does not hold is told. */
static void need(bool holds, const char *format, ...) PRINTFRR(2, 3);
static void need(bool holds, const char *format, ...)
{
	va_list args;

	if (holds || red[0])
		return;
	va_start(args, format);
	vsnprintfrr(red, sizeof(red), format, args);
	va_end(args);
}

/* Only 3 of 3 unknown frames, none of the known ones, and no frame that is missing. */
static bool every_count(void)
{
	const unsigned int all = ZEBRA_TC_MISS_FRAMES, max = all + 2;

	for (unsigned int i = 0; i < max * max * max * max; i++) {
		const struct zebra_tc_miss_counts c = {
			.unknown_taken = i % max,
			.unknown_left = i / max % max,
			.known_taken = i / max / max % max,
			.known_left = i / max / max / max,
		};
		const bool whole = c.unknown_taken + c.unknown_left == all &&
				   c.known_taken + c.known_left == all;
		uint8_t said = zebra_tc_miss_said_of(&c);
		uint8_t want = ZEBRA_TC_MISS_SAID_OTHERS_TAKEN;

		if (whole && c.unknown_taken == all && c.known_taken == 0)
			want = ZEBRA_TC_MISS_SAID_RIGHT;
		if (whole && c.unknown_taken == 0 && c.known_taken == 0)
			want = ZEBRA_TC_MISS_SAID_NONE_TAKEN;
		if (whole && c.unknown_taken == all && c.known_taken == all)
			want = ZEBRA_TC_MISS_SAID_ALL_TAKEN;
		need(said == want, "taken %u and %u, left %u and %u: %u", c.unknown_taken,
		     c.known_taken, c.unknown_left, c.known_left, said);
	}
	return !red[0];
}

static const enum zebra_tc_miss_config configs[] = {
	ZEBRA_TC_MISS_CONFIG_UNREADABLE,
	ZEBRA_TC_MISS_CONFIG_SILENT,
	ZEBRA_TC_MISS_CONFIG_ON,
	ZEBRA_TC_MISS_CONFIG_OFF,
};

/* A row is written in one case alone: frames were seen to be told apart. */
static bool every_word(void)
{
	for (unsigned int said = 0; said <= ZEBRA_TC_MISS_SAID_MAX; said++)
		for (unsigned int i = 0; i < array_size(configs); i++) {
			const struct zebra_tc_miss_event segment = { .kind = ZEBRA_TC_MISS_SEGMENT };
			const struct zebra_tc_miss_event ended = { .kind = ZEBRA_TC_MISS_ENDED,
								   .said = said,
								   .config = configs[i] };
			const bool broken = said >= ZEBRA_TC_MISS_SAID_NONE_TAKEN &&
					    said <= ZEBRA_TC_MISS_SAID_OTHERS_TAKEN;
			const bool refused = said == ZEBRA_TC_MISS_SAID_REFUSED ||
					     said == ZEBRA_TC_MISS_SAID_NOT_SHOWN;
			const bool frame = broken || refused || said == ZEBRA_TC_MISS_SAID_RIGHT;
			const bool off = !frame && configs[i] == ZEBRA_TC_MISS_CONFIG_OFF;
			struct zebra_tc_miss miss = {};
			char reason[256] = "";

			zebra_tc_miss_step(&miss, &segment);
			zebra_tc_miss_step(&miss, &ended);
			zebra_tc_miss_reason(&miss, reason, sizeof(reason));
			need(zebra_tc_miss_said_nothing(said) == !frame, "word %u asks", said);
			need(miss.state == (said == ZEBRA_TC_MISS_SAID_RIGHT ? ZEBRA_TC_MISS_VERIFIED
					    : broken || off ? ZEBRA_TC_MISS_BROKEN
					    : refused	    ? ZEBRA_TC_MISS_UNSUPPORTED
							    : ZEBRA_TC_MISS_UNVERIFIED),
			     "word %u, configuration %u: %s", said, configs[i],
			     zebra_tc_miss_state2str(miss.state));
			need(miss.by == (frame ? ZEBRA_TC_MISS_BY_FRAME
					 : off ? ZEBRA_TC_MISS_BY_CONFIG
					       : ZEBRA_TC_MISS_BY_NONE),
			     "word %u, configuration %u: by %s", said, configs[i],
			     zebra_tc_miss_by2str(miss.by));
			need((zebra_tc_miss_row_of(miss.state) == ZEBRA_TC_MISS_ROW_WANTED) ==
				     (said == ZEBRA_TC_MISS_SAID_RIGHT),
			     "word %u: the row", said);
			need(zebra_tc_miss_alarm(miss.state) == (said != ZEBRA_TC_MISS_SAID_RIGHT),
			     "word %u: the alarm", said);
			need(strlen(reason) > 20 && strlen(reason) < sizeof(reason) - 1,
			     "word %u: the reason \"%s\"", said, reason);
		}
	return !red[0];
}

/* What can happen: a segment comes, a pass ends, a test ends with each kind of word. */
static const struct zebra_tc_miss_event happens[] = {
	{ .kind = ZEBRA_TC_MISS_SEGMENT },
	{ .kind = ZEBRA_TC_MISS_PASS, .left = true },
	{ .kind = ZEBRA_TC_MISS_PASS, .left = true, .whole = true },
	{ .kind = ZEBRA_TC_MISS_PASS },
	{ .kind = ZEBRA_TC_MISS_PASS, .whole = true },
	{ .kind = ZEBRA_TC_MISS_ENDED, .said = ZEBRA_TC_MISS_SAID_RIGHT },
	{ .kind = ZEBRA_TC_MISS_ENDED, .said = ZEBRA_TC_MISS_SAID_NONE_TAKEN },
	{ .kind = ZEBRA_TC_MISS_ENDED, .said = ZEBRA_TC_MISS_SAID_REFUSED },
	{ .kind = ZEBRA_TC_MISS_ENDED,
	  .said = ZEBRA_TC_MISS_SAID_NOTHING,
	  .config = ZEBRA_TC_MISS_CONFIG_ON },
	{ .kind = ZEBRA_TC_MISS_ENDED,
	  .said = ZEBRA_TC_MISS_SAID_NO_RIGHT,
	  .config = ZEBRA_TC_MISS_CONFIG_OFF },
};

#define DEEP 6

static bool order_run(unsigned int order)
{
	struct zebra_tc_miss miss = {};
	/* what this program knows: a test is out, frames had the word, an answer, a clean pass */
	bool out = false, frames = false, answered = false, clean = false;

	for (unsigned int i = 0, rest = order; i < DEEP; i++, rest /= array_size(happens)) {
		const struct zebra_tc_miss_event *event = &happens[rest % array_size(happens)];
		const struct zebra_tc_miss before = miss;
		unsigned int todo = zebra_tc_miss_step(&miss, event);
		const bool same = miss.state == before.state && miss.by == before.by;
		const bool ends = event->kind == ZEBRA_TC_MISS_ENDED && out;
		enum zebra_tc_miss_row row = zebra_tc_miss_row_of(miss.state);

		if (event->kind == ZEBRA_TC_MISS_SEGMENT) {
			need(CHECK_FLAG(todo, ZEBRA_TC_MISS_DO_TEST) == (!out && !frames),
			     "step %u of order %u: %s", i, order,
			     "a test is out or frames had the word, and one is asked for");
			need(!!CHECK_FLAG(todo, ZEBRA_TC_MISS_DO_LOG) ==
				     (frames && zebra_tc_miss_alarm(miss.state)),
			     "step %u of order %u: %s", i, order,
			     "the segment is not told of the alarm, or twice");
			out = out || !frames;
		} else if (ends) {
			out = false;
			answered = true;
			frames = !zebra_tc_miss_said_nothing(event->said);
			clean = event->said == ZEBRA_TC_MISS_SAID_RIGHT;
			need(CHECK_FLAG(todo, ZEBRA_TC_MISS_DO_LOOK), "step %u of order %u: %s", i,
			     order, "nobody looks at the ports behind an answer");
			need(!!CHECK_FLAG(todo, ZEBRA_TC_MISS_DO_LOG) ==
				     zebra_tc_miss_alarm(miss.state),
			     "step %u of order %u: %s", i, order, "the answer is not in the log");
			need((row == ZEBRA_TC_MISS_ROW_WANTED) ==
				     (event->said == ZEBRA_TC_MISS_SAID_RIGHT),
			     "step %u of order %u: %s", i, order, "the row");
		} else {
			need(!todo && same, "step %u of order %u: %s", i, order,
			     "a pass or a late answer does something");
			if (event->kind == ZEBRA_TC_MISS_PASS && answered &&
			    row == ZEBRA_TC_MISS_ROW_GOES) {
				/* one port that was not read, and nobody knows */
				if (event->left)
					clean = false;
				else if (event->whole)
					clean = true;
			}
		}
		need(miss.testing == out, "step %u of order %u: %s", i, order,
		     "whether a test is out");
		need(answered || row == ZEBRA_TC_MISS_ROW_KEPT, "step %u of order %u: %s", i,
		     order, "the row before the answer");
		need(answered || !zebra_tc_miss_alarm(miss.state), "step %u of order %u: %s", i,
		     order, "an alarm before the answer");
		need(ends || !answered || same, "step %u of order %u: %s", i, order,
		     "the state moves without an answer");
		need(miss.settled == (answered && clean), "step %u of order %u: %s", i, order,
		     "settled");
	}
	return !red[0];
}

static bool every_order(void)
{
	unsigned int count = 1;

	for (unsigned int i = 0; i < DEEP; i++)
		count *= array_size(happens);
	for (unsigned int order = 0; order < count; order++)
		if (!order_run(order))
			return false;
	return !red[0];
}

static bool configuration_is(const char *text, enum zebra_tc_miss_config want)
{
	const size_t len = strlen(text);

	/* each cut at the end of a line gives the same word */
	for (size_t cut = 0; cut <= len; cut++) {
		enum zebra_tc_miss_config got = ZEBRA_TC_MISS_CONFIG_UNREADABLE;

		if (cut && cut < len && text[cut - 1] != '\n')
			continue;
		got = zebra_tc_miss_config_read(got, text, cut);
		got = zebra_tc_miss_config_read(got, text + cut, len - cut);
		need(got == want, "cut at %zu of \"%.60s\": %u", cut, text, got);
	}
	return !red[0];
}

static bool every_configuration(void)
{
	return configuration_is("", ZEBRA_TC_MISS_CONFIG_SILENT) &&
	       configuration_is("CONFIG_NET=y\nCONFIG_NET_TC_SKB_EXT=y\nCONFIG_VETH=m\n",
				ZEBRA_TC_MISS_CONFIG_ON) &&
	       configuration_is("CONFIG_NET_TC_SKB_EXT=y", ZEBRA_TC_MISS_CONFIG_ON) &&
	       configuration_is("CONFIG_NET=y\n# CONFIG_NET_TC_SKB_EXT is not set\n# end\n",
				ZEBRA_TC_MISS_CONFIG_OFF) &&
	       configuration_is("CONFIG_NET=y\n", ZEBRA_TC_MISS_CONFIG_SILENT) &&
	       configuration_is("CONFIG_NET_TC_SKB_EXTRA=y\n", ZEBRA_TC_MISS_CONFIG_SILENT) &&
	       configuration_is("XCONFIG_NET_TC_SKB_EXT=y\n", ZEBRA_TC_MISS_CONFIG_SILENT) &&
	       configuration_is("CONFIG_NET_TC_SKB_EXT=n\n", ZEBRA_TC_MISS_CONFIG_SILENT);
}

int main(int argc, char **argv)
{
	check("every count of the frames", every_count());
	check("every word with every configuration", every_word());
	check("every order of segments, passes and answers", every_order());
	check("the configuration names the option, denies it or is silent", every_configuration());
	return failed;
}
