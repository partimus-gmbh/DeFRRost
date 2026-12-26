// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What an address of the configuration waits for (zebra/zebra_if_addr.c).
 *
 * Each state of an address with each state of its interface and each answer, against the
 * rule written once more. Then every sequence of so many events: the configuration comes
 * and goes, "shutdown" and back, a link that comes up, a kernel that refuses the address
 * or does not, and each request, answer and message of the kernel one at a time, in the
 * order each of the three queues has. Behind each sequence all queues run empty: zebra has
 * what the kernel has, nothing is left of an address that nobody has, and the kernel gets
 * a configured one with the next chance to ask as soon as it takes it.
 */

#include <zebra.h>

#include "lib/if.h"
#include "lib/printfrr.h"

#include "zebra/zebra_if_addr.h"

#define N_EVENTS 8
#define N_QUEUE	 16
/* enough for the names of a sequence */
#define TEXT_SIZE 512

static bool all_ok = true;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	fflush(stdout);
	if (!ok)
		all_ok = false;
}

/* ---- each state ---- */

static bool every_state(void)
{
	const uint8_t flags = ZEBRA_IFC_CONFIGURED | ZEBRA_IFC_QUEUED | ZEBRA_IFC_REAL;
	bool ok = true;

	for (unsigned int n = 0; n < 1 << 8; n++) {
		const uint8_t conf = n & flags;
		const struct zif_addr_if facts = { .device = n & 8, .shutdown = n & 16 };
		const bool configured = conf & ZEBRA_IFC_CONFIGURED;
		const bool queued = conf & ZEBRA_IFC_QUEUED, real = conf & ZEBRA_IFC_REAL;
		const bool taken = n & 32, mine = n & 64, asked = n & 128;
		struct connected ifc = { .conf = conf, .request = asked ? 7 : 0 };
		enum zif_addr_next next;

		ok &= zif_addr_waits(&ifc, &facts) ==
		      (configured && !queued && facts.device && !facts.shutdown);

		/* 0 is the number of no request, also where nothing is asked */
		next = zif_addr_answered(&ifc, mine ? 7 : asked ? 6 : 0, taken);
		if (!mine || !asked || taken || real)
			ok &= next == ZIF_ADDR_STAYS && ifc.conf == conf;
		else
			ok &= next == (configured ? ZIF_ADDR_STAYS : ZIF_ADDR_ENDS) &&
			      ifc.conf == (conf & ~ZEBRA_IFC_QUEUED);
		ok &= ifc.request == (asked && !mine ? 7U : 0U);

		ifc = (struct connected){ .conf = conf, .request = asked ? 7 : 0 };
		next = zif_addr_unconfigured(&ifc, &facts);
		ok &= !(ifc.conf & ZEBRA_IFC_CONFIGURED);
		if (real || ((queued || asked) && facts.device))
			ok &= next == (queued || asked ? ZIF_ADDR_DELETE : ZIF_ADDR_STAYS) &&
			      ifc.conf == (conf & ZEBRA_IFC_REAL);
		else
			ok &= next == ZIF_ADDR_ENDS;

		zif_addr_asked(&ifc, 9);
		ok &= ifc.request == 9 && (ifc.conf & ZEBRA_IFC_QUEUED);
	}
	return ok;
}

/* ---- every sequence ---- */

struct queue {
	uint8_t n;
	int8_t item[N_QUEUE];
};

struct world {
	/* zebra: the address in its list, or none */
	bool listed;
	struct connected ifc;
	struct zif_addr_if facts;
	bool configured;
	int8_t last_request;
	/* a delete was sent since all queues were empty */
	bool deleted;
	/* the kernel */
	bool has, refuses;
	/* to the kernel: the number of an add, negative for a delete */
	struct queue requests;
	/* from the kernel: the number of a request, negative when the address is not there */
	struct queue answers;
	/* from the kernel: 1 for an address that is there, 0 for one that is gone */
	struct queue messages;
};

/* no answer is read, as if nobody asked for the result */
static bool deaf;

static void put(struct queue *queue, int8_t item)
{
	assert(queue->n < N_QUEUE);
	queue->item[queue->n++] = item;
}

static int8_t get(struct queue *queue)
{
	int8_t item = queue->item[0];

	memmove(queue->item, queue->item + 1, --queue->n);
	return item;
}

static void ends(struct world *w)
{
	w->listed = false;
	w->ifc = (struct connected){};
}

/* A chance to ask */
static void chance(struct world *w)
{
	if (!w->listed || !zif_addr_waits(&w->ifc, &w->facts))
		return;
	zif_addr_asked(&w->ifc, ++w->last_request);
	put(&w->requests, w->last_request);
}

static void kernel_acts(struct world *w)
{
	int8_t request = get(&w->requests);
	bool changes = request > 0 ? !w->has && !w->refuses : w->has;

	/* it refuses one that it has already, too */
	put(&w->answers, request > 0 && changes ? request : -abs(request));
	if (!changes)
		return;
	w->has = request > 0;
	put(&w->messages, w->has);
}

static void answer_read(struct world *w)
{
	int8_t answer = get(&w->answers);

	if (w->listed && !deaf &&
	    zif_addr_answered(&w->ifc, abs(answer), answer > 0) == ZIF_ADDR_ENDS)
		ends(w);
}

/* zebra/connected.c */
static void message_read(struct world *w)
{
	const uint8_t there = ZEBRA_IFC_REAL | ZEBRA_IFC_QUEUED;

	if (get(&w->messages)) {
		if (!w->listed || !CHECK_FLAG(w->ifc.conf, ZEBRA_IFC_REAL) ||
		    !CHECK_FLAG(w->ifc.conf, ZEBRA_IFC_QUEUED))
			w->ifc = (struct connected){
				.conf = there | (w->ifc.conf & ZEBRA_IFC_CONFIGURED),
				.request = w->ifc.request,
			};
		w->listed = true;
	} else if (w->listed) {
		UNSET_FLAG(w->ifc.conf, there);
		if (!CHECK_FLAG(w->ifc.conf, ZEBRA_IFC_CONFIGURED))
			ends(w);
	}
}

/*
 * Behind a delete the kernel's messages say what went and what came since, and nothing in
 * them says which of two requests each is about. The configuration takes the address out
 * again only when they are read: in between zebra can take it for gone.
 */
static bool messages_are_out(const struct world *w)
{
	return w->deleted && w->messages.n;
}

/* False: the event does nothing here, so what follows it follows without it too. */
static bool happens(struct world *w, int event)
{
	if (!w->requests.n && !w->answers.n && !w->messages.n)
		w->deleted = false;
	switch (event) {
	case 0:
		if (w->configured)
			return false;
		w->configured = true;
		w->listed = true;
		SET_FLAG(w->ifc.conf, ZEBRA_IFC_CONFIGURED);
		chance(w);
		return true;
	case 1:
		if (!w->configured || messages_are_out(w))
			return false;
		w->configured = false;
		switch (zif_addr_unconfigured(&w->ifc, &w->facts)) {
		case ZIF_ADDR_STAYS:
			break;
		case ZIF_ADDR_DELETE:
			zif_addr_delete_asked(&w->ifc, ++w->last_request);
			put(&w->requests, -w->last_request);
			w->deleted = true;
			break;
		case ZIF_ADDR_ENDS:
			ends(w);
			break;
		}
		return true;
	case 2:
		w->refuses = !w->refuses;
		return true;
	case 3:
		w->facts.shutdown = !w->facts.shutdown;
		chance(w);
		return true;
	case 4:
		if (!w->listed || !zif_addr_waits(&w->ifc, &w->facts))
			return false;
		chance(w);
		return true;
	case 5:
		if (!w->requests.n)
			return false;
		kernel_acts(w);
		return true;
	case 6:
		if (!w->answers.n)
			return false;
		answer_read(w);
		return true;
	case 7:
		if (!w->messages.n)
			return false;
		message_read(w);
		return true;
	}
	return false;
}

static void settles(struct world *w)
{
	while (happens(w, 5) || happens(w, 6) || happens(w, 7))
		;
}

static bool is_right(const struct world *before)
{
	struct world w = *before;

	settles(&w);
	if (w.has != (w.listed && CHECK_FLAG(w.ifc.conf, ZEBRA_IFC_REAL)))
		return false;
	if (!w.configured)
		return !w.has && !w.listed;

	w.refuses = false;
	w.facts.shutdown = false;
	chance(&w);
	settles(&w);
	return w.has;
}

static unsigned long n_worlds;

/* Every sequence of so many events more, its last one is written to the front of text. */
static bool every_sequence(const struct world *before, int more, char *text)
{
	static const char *const names[N_EVENTS] = {
		"configured",	    "not configured", "the kernel refuses, or not",
		"shutdown, or not", "link up",	      "the kernel acts",
		"answer",	    "message",
	};

	n_worlds++;
	if (!is_right(before)) {
		printf("  wrong behind:%s\n", text);
		return false;
	}
	if (!more)
		return true;
	for (int event = 0; event < N_EVENTS; event++) {
		struct world after = *before;
		size_t len = strlen(text);
		bool ok;

		if (!happens(&after, event))
			continue;
		snprintfrr(text + len, TEXT_SIZE - len, " %s,", names[event]);
		ok = every_sequence(&after, more - 1, text);
		text[len] = '\0';
		if (!ok)
			return false;
	}
	return true;
}

int main(int argc, char **argv)
{
	const struct world start = { .facts = { .device = true } };
	char text[TEXT_SIZE] = "";

	result("every state of an address", every_state());
	result("every sequence of ten events", every_sequence(&start, 10, text));
	printf("  %lu worlds\n", n_worlds);

	/* the walk finds what it is there for */
	deaf = true;
	result("a zebra that reads no answer is found", !every_sequence(&start, 5, text));
	return all_ok ? 0 : 1;
}
