// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The numbers a daemon gives to its next-hop groups, without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"
#include "nhg_numbers.h"

DEFINE_MTYPE_STATIC(LIB, NHG_NUMBERS, "Nexthop group numbers");

enum number_state {
	NUMBER_FREE = 0,
	NUMBER_DRAWN,
	/* given back: the count passes it once */
	NUMBER_RESTS,
};

struct nhg_window nhg_window(const uint32_t *held, size_t count, struct nhg_window range,
			     uint32_t longest)
{
	struct nhg_window best = {};
	uint64_t best_length = 0;
	/* the number behind the last held one, it can lie behind every uint32_t */
	uint64_t begin = range.first;

	for (size_t i = 0; i <= count && begin <= range.last; i++) {
		bool rest = i == count || held[i] > range.last;
		uint64_t end = rest ? (uint64_t)range.last + 1 : held[i];

		if (end > begin && end - begin > best_length) {
			best_length = end - begin;
			best.first = begin;
		}
		if (rest)
			break;
		if (end >= begin)
			begin = end + 1;
	}

	if (!best_length || !longest)
		return (struct nhg_window){};

	best.last = best.first + MIN(best_length, longest) - 1;
	return best;
}

static uint32_t window_size(const struct nhg_window *window)
{
	return window->first ? window->last - window->first + 1 : 0;
}

bool nhg_numbers_told(struct nhg_numbers *numbers, struct nhg_window window)
{
	if (numbers->state || !window.first || window.last < window.first)
		return false;

	numbers->window = window;
	numbers->next = 0;
	numbers->state = XCALLOC(MTYPE_NHG_NUMBERS, window_size(&window));
	return true;
}

uint32_t nhg_numbers_draw(struct nhg_numbers *numbers)
{
	uint32_t size = window_size(&numbers->window);

	/* once around at most: a rest that ends here is over for the next draw */
	for (uint32_t passed = 0; passed < size; passed++) {
		uint32_t at = numbers->next;

		numbers->next = at + 1 < size ? at + 1 : 0;
		if (numbers->state[at] == NUMBER_FREE) {
			numbers->state[at] = NUMBER_DRAWN;
			return numbers->window.first + at;
		}
		if (numbers->state[at] == NUMBER_RESTS)
			numbers->state[at] = NUMBER_FREE;
	}

	return 0;
}

void nhg_numbers_give_back(struct nhg_numbers *numbers, uint32_t number)
{
	uint32_t size = window_size(&numbers->window);
	uint32_t at, ahead;

	if (!size || number < numbers->window.first || number > numbers->window.last)
		return;

	at = number - numbers->window.first;
	if (numbers->state[at] != NUMBER_DRAWN)
		return;

	/* so many numbers the count passes before it is there */
	ahead = at >= numbers->next ? at - numbers->next : size - numbers->next + at;
	numbers->state[at] = ahead < size - size / 2 ? NUMBER_RESTS : NUMBER_FREE;
}

void nhg_numbers_fini(struct nhg_numbers *numbers)
{
	XFREE(MTYPE_NHG_NUMBERS, numbers->state);
	*numbers = (struct nhg_numbers){};
}
