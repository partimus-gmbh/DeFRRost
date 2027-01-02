// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds the name of a pseudowire (zebra/zebra_pw_name.c), over every
 * sequence of up to five events from a free name:
 * - a static pseudowire holds a name only while the configuration has it;
 * - a configured name is never left free: the static pseudowire holds it
 *   unless a client does;
 * - a client keeps the name until it lets it go, and never takes a held
 *   one;
 * and the actions while zebra shuts down: nothing new is made.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <stdio.h>
#include <string.h>

#include "zebra/zebra_pw_name.h"

#define DEPTH 5

static const char *const holders[] = { "free", "static", "client" };
static const char *const events[] = { "static set", "static unset", "client add", "client gone" };

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The events of a sequence, for a failure's line. */
static void print_sequence(const int *seq, int len)
{
	printf("  after:");
	for (int i = 0; i < len; i++)
		printf(" %s,", events[seq[i]]);
	printf("\n");
}

/*
 * Every sequence of len events from a free, unconfigured name holds the
 * rules at every step: the number of steps that broke one.
 */
static int walk(int *seq, int len, enum pw_name_holder holder, bool configured)
{
	int broken = 0;

	for (int ev = PW_NAME_STATIC_SET; ev <= PW_NAME_CLIENT_GONE; ev++) {
		enum pw_name_holder after;
		enum pw_name_action action;
		bool conf = configured;
		bool client_before = holder == PW_NAME_CLIENT;

		/* a client lets go only a name it holds */
		if (ev == PW_NAME_CLIENT_GONE && !client_before)
			continue;
		if (ev == PW_NAME_STATIC_SET)
			conf = true;
		if (ev == PW_NAME_STATIC_UNSET)
			conf = false;
		action = pw_name_next(holder, conf, ev, false);
		after = pw_name_holder_after(holder, action);
		seq[len] = ev;

		if (after == PW_NAME_STATIC && !conf) {
			print_sequence(seq, len + 1);
			printf("  a static pseudowire without configuration\n");
			broken++;
		}
		if (conf && after == PW_NAME_FREE) {
			print_sequence(seq, len + 1);
			printf("  a configured name left free\n");
			broken++;
		}
		if (client_before && ev != PW_NAME_CLIENT_GONE && after != PW_NAME_CLIENT) {
			print_sequence(seq, len + 1);
			printf("  the client lost the name to %s\n", events[ev]);
			broken++;
		}
		if (ev == PW_NAME_CLIENT_ADD && holder != PW_NAME_FREE &&
		    after == PW_NAME_CLIENT && !client_before) {
			print_sequence(seq, len + 1);
			printf("  a client took a name the static pseudowire holds\n");
			broken++;
		}
		if (len + 1 < DEPTH)
			broken += walk(seq, len + 1, after, conf);
	}
	return broken;
}

static void sequence_cases(void)
{
	int seq[DEPTH];

	check("sequences: every sequence of up to five events keeps the rules",
	      walk(seq, 0, PW_NAME_FREE, false) == 0);
}

/* the action of one event, by name */
static void action_case(const char *name, enum pw_name_holder holder, bool configured,
			enum pw_name_event event, bool stopping, enum pw_name_action want)
{
	enum pw_name_action got = pw_name_next(holder, configured, event, stopping);

	if (got != want)
		printf("  %s on a %s name: action %d, not %d\n", events[event], holders[holder],
		       got, want);
	check(name, got == want);
}

static void action_cases(void)
{
	action_case("action: the configuration takes a free name", PW_NAME_FREE, true,
		    PW_NAME_STATIC_SET, false, PW_NAME_STATIC_TAKE);
	action_case("action: the configuration changes the static pseudowire", PW_NAME_STATIC,
		    true, PW_NAME_STATIC_SET, false, PW_NAME_STATIC_CHANGE);
	action_case("action: the configuration waits for a client's name", PW_NAME_CLIENT, true,
		    PW_NAME_STATIC_SET, false, PW_NAME_STATIC_WAIT);
	action_case("action: the configuration's removal drops the static pseudowire",
		    PW_NAME_STATIC, false, PW_NAME_STATIC_UNSET, false, PW_NAME_STATIC_DROP);
	action_case("action: the configuration's removal leaves a client's pseudowire",
		    PW_NAME_CLIENT, false, PW_NAME_STATIC_UNSET, false, PW_NAME_NONE);
	action_case("action: a client takes a free name", PW_NAME_FREE, false, PW_NAME_CLIENT_ADD,
		    false, PW_NAME_CLIENT_TAKE);
	action_case("action: a client is refused the static pseudowire's name", PW_NAME_STATIC,
		    true, PW_NAME_CLIENT_ADD, false, PW_NAME_CLIENT_REFUSE);
	action_case("action: a client is refused another client's name", PW_NAME_CLIENT, false,
		    PW_NAME_CLIENT_ADD, false, PW_NAME_CLIENT_REFUSE);
	action_case("action: a client's name goes to the waiting configuration", PW_NAME_CLIENT,
		    true, PW_NAME_CLIENT_GONE, false, PW_NAME_CLIENT_DROP_STATIC_TAKE);
	action_case("action: a client's name is free without configuration", PW_NAME_CLIENT, false,
		    PW_NAME_CLIENT_GONE, false, PW_NAME_CLIENT_DROP);
	action_case("stopping: a client's name goes, the configuration takes nothing",
		    PW_NAME_CLIENT, true, PW_NAME_CLIENT_GONE, true, PW_NAME_CLIENT_DROP);
	action_case("stopping: the configuration takes no free name", PW_NAME_FREE, true,
		    PW_NAME_STATIC_SET, true, PW_NAME_NONE);
	action_case("stopping: a client takes no free name", PW_NAME_FREE, false,
		    PW_NAME_CLIENT_ADD, true, PW_NAME_CLIENT_REFUSE);
}

int main(void)
{
	sequence_cases();
	action_cases();
	printf("end.\n");
	return failed;
}
