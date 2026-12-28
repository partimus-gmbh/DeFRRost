// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_redist_step(): what the clients that redistribute are to be told, for
 * each event with each set of facts, and in every order in which two routes to
 * one prefix can come and go while the kernel takes, refuses or drops them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_redist_step.h"

#define EVENTS	(ZEBRA_REDIST_REFUSED + 1)
#define FACTS	4
#define KERNELS (ZEBRA_REDIST_KERNEL_OTHER + 1)

static unsigned int failures;

static void check(const char *what, bool holds)
{
	printf("%s: %s\n", what, holds ? "OK" : "failed");
	failures += !holds;
}

static void each_fact(void)
{
	bool unknown = true, given = true, asked = true, refused = true, ends = true;
	bool between = true;
	enum zebra_redist_event event;
	unsigned int bits;

	for (event = 0; event < EVENTS; event++)
		for (bits = 0; bits < KERNELS << FACTS; bits++) {
			const struct zebra_redist_facts facts = {
				.told = bits & 1,
				.same = bits & 2,
				.asked = bits & 4,
				.installed = bits & 8,
				.kernel = bits >> FACTS,
			};
			const enum zebra_redist_does does = zebra_redist_step(event, &facts);

			if (event == ZEBRA_REDIST_TAKEN) {
				given = given && does == ZEBRA_REDIST_GIVE;
				continue;
			}
			if (event == ZEBRA_REDIST_REFUSED &&
			    facts.kernel == ZEBRA_REDIST_KERNEL_OTHER) {
				between = between && does == ZEBRA_REDIST_GIVE;
				continue;
			}
			given = given && does != ZEBRA_REDIST_GIVE;
			if (!facts.told) {
				unknown = unknown && does == ZEBRA_REDIST_NOTHING;
				continue;
			}
			if (event == ZEBRA_REDIST_DECIDED && facts.asked)
				asked = asked && does == ZEBRA_REDIST_NOTHING;
			else if (event == ZEBRA_REDIST_DECIDED)
				ends = ends && (does == ZEBRA_REDIST_TAKE_BACK) ==
						       !(facts.same && facts.installed);
			else
				refused = refused &&
					  (does == ZEBRA_REDIST_TAKE_BACK) ==
						  (facts.kernel == ZEBRA_REDIST_KERNEL_NONE);
		}
	check("a route is given when the kernel took it and never else", given);
	check("a refusal gives the route that the kernel took in between", between);
	check("nothing is taken back from clients that have nothing", unknown);
	check("nothing is taken back while an answer is to come", asked);
	check("without an answer to come only the installed route stays", ends);
	check("a refusal leaves the route that the kernel and its protocol have", refused);
}

/* The two routes to the prefix, SECOND is the better one */
enum route { NONE, FIRST, SECOND, ROUTES };

enum happens {
	FIRST_FLIPS,
	SECOND_FLIPS,
	TAKEN,
	REFUSED,
	LOST,
	EARLIER, /* the kernel takes a route that was asked for before, the answer is still out */
	HAPPENS,
};

struct model {
	bool given[ROUTES];
	enum route fib;	      /* has the place in the FIB */
	enum route kernel;    /* what the kernel has */
	enum route installed; /* what zebra knows of that, by the last answer */
	enum route told;      /* what the clients have */
	bool asked;
	/* the kernel's old route goes with a refusal, as for IPv6 without replace semantics */
	bool refusal_drops;
};

static void step(struct model *model, enum zebra_redist_event event)
{
	const struct zebra_redist_facts facts = {
		.told = model->told != NONE,
		.same = model->told == model->fib,
		.kernel = !model->given[model->kernel]	 ? ZEBRA_REDIST_KERNEL_NONE
			  : model->kernel == model->told ? ZEBRA_REDIST_KERNEL_TOLD
							 : ZEBRA_REDIST_KERNEL_OTHER,
		.asked = model->asked,
		.installed = model->fib != NONE && model->installed == model->fib,
	};

	switch (zebra_redist_step(event, &facts)) {
	case ZEBRA_REDIST_NOTHING:
		break;
	case ZEBRA_REDIST_GIVE:
		model->told = model->kernel;
		break;
	case ZEBRA_REDIST_TAKE_BACK:
		model->told = NONE;
		break;
	}
}

static void decide(struct model *model)
{
	const enum route before = model->fib;

	model->fib = model->given[SECOND] ? SECOND : model->given[FIRST] ? FIRST : NONE;
	if (model->fib == NONE)
		model->kernel = model->installed = NONE;
	/* another one is always asked for, the same one while it is not known to be there */
	model->asked = model->fib != NONE &&
		       (model->asked || model->fib != before || model->installed != model->fib);
	step(model, ZEBRA_REDIST_DECIDED);
}

/* false: it can not happen now */
static bool happens(struct model *model, enum happens what)
{
	if (what >= TAKEN && !model->asked)
		return false;

	switch (what) {
	case FIRST_FLIPS:
	case SECOND_FLIPS:
		model->given[FIRST + what] = !model->given[FIRST + what];
		decide(model);
		break;
	case TAKEN:
		model->asked = false;
		model->kernel = model->installed = model->fib;
		step(model, ZEBRA_REDIST_TAKEN);
		break;
	case REFUSED:
		model->asked = false;
		if (model->refusal_drops)
			model->kernel = NONE;
		if (model->refusal_drops || model->installed == model->fib)
			model->installed = NONE;
		step(model, ZEBRA_REDIST_REFUSED);
		break;
	case LOST:
		model->asked = false;
		model->kernel = model->installed = NONE;
		decide(model);
		break;
	case EARLIER:
		model->kernel = model->fib == FIRST ? SECOND : FIRST;
		break;
	case HAPPENS:
		break;
	}
	return true;
}

static bool holds(const struct model *model)
{
	if (model->asked)
		return true;
	return model->told == (model->given[model->kernel] ? model->kernel : NONE);
}

static bool every_order(struct model model, unsigned int left, size_t *tried)
{
	enum happens what;
	bool all = true;

	for (what = 0; what < HAPPENS; what++) {
		struct model next = model;

		if (!happens(&next, what))
			continue;
		(*tried)++;
		all = all && holds(&next);
		if (left > 1)
			all = every_order(next, left - 1, tried) && all;
	}
	return all;
}

int main(int argc, char **argv)
{
	size_t tried = 0;

	each_fact();
	check("at rest the clients have what the kernel forwards by",
	      every_order((struct model){}, 10, &tried));
	check("the same where a refusal drops the route before",
	      every_order((struct model){ .refusal_drops = true }, 10, &tried));
	printf("%zu steps\n", tried);
	printf("end.\n");
	return failures != 0;
}
