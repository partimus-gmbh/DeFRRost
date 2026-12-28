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

#define EVENTS	(ZEBRA_REDIST_TAKEN + 1)
#define KERNELS (ZEBRA_REDIST_KERNEL_OTHER + 1)

static unsigned int failures;

static void check(const char *what, bool holds)
{
	printf("%s: %s\n", what, holds ? "OK" : "failed");
	failures += !holds;
}

static void each_fact(void)
{
	bool taken = true, asked = true, unknown = true, back = true, stays = true, other = true;
	bool renewed = true;
	unsigned int event, kernel, bits;

	for (event = 0; event < EVENTS; event++)
		for (kernel = 0; kernel < KERNELS; kernel++)
			for (bits = 0; bits < 8; bits++) {
				const struct zebra_redist_facts facts = {
					.told = bits & 1,
					.asked = bits & 2,
					.kernel = kernel,
					.renewed = bits & 4,
				};
				const enum zebra_redist_does does = zebra_redist_step(event,
										      &facts);

				if (event == ZEBRA_REDIST_TAKEN)
					taken = taken && does == ZEBRA_REDIST_GIVE;
				else if (facts.asked)
					asked = asked && does == ZEBRA_REDIST_NOTHING;
				else if (kernel == ZEBRA_REDIST_KERNEL_OTHER)
					other = other && does == ZEBRA_REDIST_GIVE;
				else if (kernel == ZEBRA_REDIST_KERNEL_TOLD)
					stays = stays && does == ZEBRA_REDIST_NOTHING;
				else if (facts.told && facts.renewed)
					renewed = renewed && does == ZEBRA_REDIST_NOTHING;
				else if (facts.told)
					back = back && does == ZEBRA_REDIST_TAKE_BACK;
				else
					unknown = unknown && does == ZEBRA_REDIST_NOTHING;
			}
	check("a route is given when the kernel took it", taken);
	check("nothing changes while an answer is to come", asked);
	check("without one to come the route that the kernel took in between is given", other);
	check("the route that the kernel has still stays", stays);
	check("a route that the kernel has no more is taken back", back);
	check("a route that the kernel has still stays when its protocol has a newer one", renewed);
	check("nothing is taken back from clients that have nothing", unknown);
}

/* The two routes to the prefix, SECOND is the better one */
enum route { NONE, FIRST, SECOND, ROUTES };

enum happens {
	FIRST_FLIPS,
	SECOND_FLIPS,
	FIRST_RENEWED,
	SECOND_RENEWED,
	TAKEN,
	REFUSED, /* or the request failed at once */
	LOST,
	EARLIER, /* the kernel takes a route that was asked for before, this one is still out */
	HAPPENS,
};

/* A route of the kernel or of the clients, with its version */
struct version {
	enum route route;
	unsigned int number;
};

struct model {
	bool given[ROUTES];
	unsigned int number[ROUTES]; /* a renewed route has another one */
	enum route fib;		     /* has the place in the FIB */
	struct version kernel;	     /* what the kernel has */
	struct version told;	     /* what the clients have */
	bool installed;		     /* zebra knows that the kernel has the one in the FIB */
	/* the clients never had a route of the kernel's protocol, or lost it since */
	bool untold;
	bool asked;
	/* the kernel's old route goes with a refusal, as for IPv6 without replace semantics */
	bool refusal_drops;
};

static bool is_same(const struct version *a, const struct version *b)
{
	return a->route == b->route && (a->route == NONE || a->number == b->number);
}

/* The entry of the kernel's route is there */
static bool is_known(const struct model *model)
{
	const enum route route = model->kernel.route;

	return route != NONE && model->given[route] && model->kernel.number == model->number[route];
}

/* The kernel has a route before the one in the FIB, which is of the same protocol */
static bool is_renewed(const struct model *model)
{
	return model->kernel.route != NONE && !is_known(model) && model->fib == model->kernel.route;
}

static void step(struct model *model, enum zebra_redist_event event)
{
	const struct zebra_redist_facts facts = {
		.told = model->told.route != NONE,
		.asked = model->asked,
		.kernel = !is_known(model)			  ? ZEBRA_REDIST_KERNEL_NONE
			  : is_same(&model->kernel, &model->told) ? ZEBRA_REDIST_KERNEL_TOLD
								  : ZEBRA_REDIST_KERNEL_OTHER,
		.renewed = is_renewed(model) && model->told.route == model->kernel.route,
	};

	switch (zebra_redist_step(event, &facts)) {
	case ZEBRA_REDIST_NOTHING:
		break;
	case ZEBRA_REDIST_GIVE:
		model->told = model->kernel;
		model->untold = false;
		break;
	case ZEBRA_REDIST_TAKE_BACK:
		model->told.route = NONE;
		model->untold = true;
		break;
	}
}

static void decide(struct model *model)
{
	const enum route before = model->fib;

	model->fib = model->given[SECOND] ? SECOND : model->given[FIRST] ? FIRST : NONE;
	if (model->fib == NONE)
		model->kernel.route = NONE;
	if (model->fib != before)
		model->installed = false;
	/* another one is always asked for, the same one while it is not known to be there */
	model->asked = model->fib != NONE && (model->asked || !model->installed);
	step(model, ZEBRA_REDIST_DECIDED);
}

static void kernel_takes(struct model *model, enum route route)
{
	model->kernel.route = route;
	model->kernel.number = model->number[route];
	model->untold = model->told.route != route;
}

/* false: it can not happen now */
static bool happens(struct model *model, enum happens what)
{
	enum route route;

	if (what >= TAKEN && !model->asked)
		return false;

	switch (what) {
	case FIRST_FLIPS:
	case SECOND_FLIPS:
		route = FIRST + (what - FIRST_FLIPS);
		model->given[route] = !model->given[route];
		model->number[route]++;
		decide(model);
		break;
	case FIRST_RENEWED:
	case SECOND_RENEWED:
		route = FIRST + (what - FIRST_RENEWED);
		if (!model->given[route])
			return false;
		model->number[route]++;
		if (model->fib == route)
			model->installed = false;
		decide(model);
		break;
	case TAKEN:
		model->asked = false;
		model->installed = true;
		kernel_takes(model, model->fib);
		step(model, ZEBRA_REDIST_TAKEN);
		break;
	case REFUSED:
		model->asked = model->installed = false;
		if (model->refusal_drops)
			model->kernel.route = NONE;
		step(model, ZEBRA_REDIST_DECIDED);
		break;
	case LOST:
		model->asked = model->installed = false;
		model->kernel.route = NONE;
		decide(model);
		break;
	case EARLIER:
		kernel_takes(model, model->fib == FIRST ? SECOND : FIRST);
		step(model, ZEBRA_REDIST_DECIDED);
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
	if (is_known(model))
		return is_same(&model->told, &model->kernel);
	/* without an entry a route of the protocol stays, and none comes */
	return model->told.route ==
	       (is_renewed(model) && !model->untold ? model->kernel.route : NONE);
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
	      every_order((struct model){}, 8, &tried));
	check("the same where a refusal drops the route before",
	      every_order((struct model){ .refusal_drops = true }, 8, &tried));
	printf("%zu steps\n", tried);
	printf("end.\n");
	return failures != 0;
}
