// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What an address of the configuration waits for (zebra/zebra_if_addr.c).
 *
 * Each state of an address with each state of its interface and each answer, against the
 * rule written once more. Then every sequence of so many events: the configuration comes
 * and goes, "shutdown" and back, news of a link that is up, an MTU that gets too small for
 * the address and grows again, a device that goes and a new one, a delete that the kernel
 * refuses, and each request, answer
 * and message of the kernel one at a time. Each of the three queues has its order, and an
 * answer comes behind the messages that are older. Behind each sequence all queues run
 * empty: zebra has what the kernel has, nothing is left of an address that nobody has, and
 * a configured one is there whenever the kernel takes it and there is no "shutdown". An
 * address whose last delete was refused goes with the next event that may help it.
 */

#include <zebra.h>

#include "lib/if.h"
#include "lib/printfrr.h"

#include "zebra/zebra_if_addr.h"

#define N_EVENTS 10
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

	for (unsigned int n = 0; n < 1 << 11; n++) {
		const uint8_t conf = n & flags;
		const struct zif_addr_if facts = { .device = n & 8,
						   .shutdown = n & 16,
						   .of_set = n & 1024 };
		const bool configured = conf & ZEBRA_IFC_CONFIGURED;
		const bool queued = conf & ZEBRA_IFC_QUEUED, real = conf & ZEBRA_IFC_REAL;
		const bool present = n & 32, mine = n & 64, asked = n & 128;
		const bool again = n & 256, del = n & 512;
		const struct connected before = {
			.conf = conf,
			.request = asked ? 7 : 0,
			.request_again = again,
			.request_delete = del,
		};
		const bool waits = configured && (!queued || del) && facts.device &&
				   !facts.shutdown && !facts.of_set;
		const bool refused = !present && !real;
		struct connected ifc = before;
		enum zif_addr_next next, due;

		ok &= zif_addr_waits(&ifc, &facts) == waits;

		/* what comes while a request is out is remembered */
		due = waits ? ZIF_ADDR_ASK
		      : !configured && del && !asked && facts.device && !facts.of_set
			      ? ZIF_ADDR_DELETE
			      : ZIF_ADDR_STAYS;
		ok &= zif_addr_chance(&ifc, &facts) == due && ifc.request_again == asked &&
		      ifc.conf == conf && ifc.request == before.request &&
		      ifc.request_delete == del;

		/* 0 is the number of no request, also where nothing is asked */
		ifc = before;
		next = zif_addr_answered(&ifc, mine ? 7 : asked ? 6 : 0, present, &facts);
		if (!mine || !asked) {
			ok &= next == ZIF_ADDR_STAYS && !memcmp(&ifc, &before, sizeof(ifc));
		} else {
			const bool still_queued = queued && !refused;

			due = configured && !still_queued && facts.device && !facts.shutdown &&
					      !facts.of_set
				      ? ZIF_ADDR_ASK
			      : !configured && present && del && facts.device && !facts.of_set
				      ? ZIF_ADDR_DELETE
				      : ZIF_ADDR_STAYS;
			ok &= next == (refused && !configured ? ZIF_ADDR_ENDS
				       : again		      ? due
							      : ZIF_ADDR_STAYS);
			ok &= ifc.conf == (refused ? conf & ~ZEBRA_IFC_QUEUED : conf);
			ok &= !ifc.request && !ifc.request_again;
			ok &= ifc.request_delete == (present && del && !configured);
		}

		ifc = before;
		next = zif_addr_unconfigured(&ifc, &facts);
		ok &= !(ifc.conf & ZEBRA_IFC_CONFIGURED);
		/* the set keeps what is there, and what is out is answered */
		if (facts.of_set && facts.device && (real || asked))
			ok &= next == ZIF_ADDR_STAYS && ifc.request == before.request &&
			      ifc.request_delete == (asked && del) &&
			      ifc.conf == (conf & (asked ? ~ZEBRA_IFC_CONFIGURED : ZEBRA_IFC_REAL));
		else if (real || ((queued || asked || del) && facts.device && !facts.of_set))
			ok &= next == ZIF_ADDR_DELETE && ifc.conf == (conf & ZEBRA_IFC_REAL);
		else
			ok &= next == ZIF_ADDR_ENDS;

		ifc = before;
		next = zif_addr_device_gone(&ifc);
		ok &= next == (configured ? ZIF_ADDR_STAYS : ZIF_ADDR_ENDS) && !ifc.request &&
		      !ifc.request_again && !ifc.request_delete &&
		      ifc.conf == (conf & ~ZEBRA_IFC_QUEUED);

		ifc = before;
		zif_addr_asked(&ifc, 9);
		ok &= ifc.request == 9 && !ifc.request_again && !ifc.request_delete &&
		      ifc.conf == (conf | ZEBRA_IFC_QUEUED);

		/* 0: the dataplane has not taken it */
		for (uint32_t request = 0; request <= 9; request += 9) {
			ifc = before;
			zif_addr_delete_asked(&ifc, request);
			ok &= ifc.request == request && !ifc.request_again && ifc.request_delete &&
			      ifc.conf == conf;
		}
	}
	return ok;
}

/* ---- every sequence ---- */

struct queue {
	uint8_t n;
	int8_t item[N_QUEUE];
	/* when the kernel or zebra put it there */
	uint8_t at[N_QUEUE];
	/* the index of the device zebra had then */
	uint8_t index[N_QUEUE];
};

struct world {
	uint8_t clock;
	/* of the device that the kernel has or had last, and of the one that zebra knows */
	uint8_t index, known_index;
	/* zebra: the address in its list, or none */
	bool listed;
	struct connected ifc;
	struct zif_addr_if facts;
	bool configured;
	int8_t last_request;
	/* the kernel refused the last delete */
	bool delete_failed;
	/* the kernel: the MTU is too small for the address, there is no device */
	bool has, refuses, no_device;
	/* to the kernel: the number of an add, negative for a delete */
	struct queue requests;
	/* from the kernel: the number of a request, negative when the address is not there */
	struct queue answers;
	/* from the kernel: IS_THERE, IS_GONE, MTU_GREW, DEVICE_WENT, DEVICE_CAME */
	struct queue messages;
};

enum { IS_GONE, IS_THERE, MTU_GREW, DEVICE_WENT, DEVICE_CAME };

/* no answer is read, as if nobody asked for the result */
static bool deaf;
/* nothing is remembered of what came while a request was out */
static bool forgetful;
/* nothing is remembered of a delete that was refused */
static bool careless;

static void put(struct world *w, struct queue *queue, int8_t item)
{
	assert(queue->n < N_QUEUE);
	queue->at[queue->n] = ++w->clock;
	queue->index[queue->n] = w->known_index;
	queue->item[queue->n++] = item;
}

static int8_t get(struct queue *queue)
{
	int8_t item = queue->item[0];

	memmove(queue->item, queue->item + 1, --queue->n);
	memmove(queue->at, queue->at + 1, queue->n);
	memmove(queue->index, queue->index + 1, queue->n);
	return item;
}

static void ends(struct world *w)
{
	w->listed = false;
	w->ifc = (struct connected){};
}

/* What zebra/interface.c does with it */
static void act(struct world *w, enum zif_addr_next next)
{
	switch (next) {
	case ZIF_ADDR_STAYS:
		break;
	case ZIF_ADDR_ASK:
		zif_addr_asked(&w->ifc, ++w->last_request);
		put(w, &w->requests, w->last_request);
		break;
	case ZIF_ADDR_DELETE:
		zif_addr_delete_asked(&w->ifc, ++w->last_request);
		put(w, &w->requests, -w->last_request);
		break;
	case ZIF_ADDR_ENDS:
		ends(w);
		break;
	}
}

/* Something came that may help the address */
static void chance(struct world *w)
{
	const bool again = w->ifc.request_again;

	if (!w->listed)
		return;
	if (careless)
		w->ifc.request_delete = false;
	act(w, zif_addr_chance(&w->ifc, &w->facts));
	if (forgetful)
		w->ifc.request_again = again;
}

static bool device_is_there(const struct world *w)
{
	return !w->no_device && w->requests.index[0] == w->index;
}

static void kernel_acts(struct world *w)
{
	const bool device = device_is_there(w);
	int8_t request = get(&w->requests);
	bool changes = device && (request > 0 ? !w->has && !w->refuses : w->has);

	if (request < 0)
		w->delete_failed = false;
	/* it tells what it did before it answers */
	if (changes) {
		w->has = request > 0;
		put(w, &w->messages, w->has ? IS_THERE : IS_GONE);
	}
	/* it refuses one that it has already, too */
	put(w, &w->answers, request > 0 && changes ? request : -abs(request));
}

/* The kernel takes the address off when the MTU is too small, and does not put it back */
static void mtu_changes(struct world *w)
{
	w->refuses = !w->refuses;
	if (!w->refuses)
		put(w, &w->messages, MTU_GREW);
	else if (w->has)
		put(w, &w->messages, IS_GONE);
	if (w->refuses)
		w->has = false;
}

static void device_goes_or_comes(struct world *w)
{
	w->no_device = !w->no_device;
	w->refuses = false;
	if (w->has)
		put(w, &w->messages, IS_GONE);
	w->has = false;
	if (!w->no_device)
		w->index++;
	put(w, &w->messages, w->no_device ? DEVICE_WENT : DEVICE_CAME);
}

static void answer_read(struct world *w)
{
	int8_t answer = get(&w->answers);

	if (w->listed && !deaf)
		act(w, zif_addr_answered(&w->ifc, abs(answer), answer > 0, &w->facts));
}

/* zebra/connected.c */
static void message_read(struct world *w)
{
	const uint8_t there = ZEBRA_IFC_REAL | ZEBRA_IFC_QUEUED;
	const int8_t message = get(&w->messages);

	if (message == MTU_GREW) {
		chance(w);
	} else if (message == DEVICE_WENT) {
		w->facts.device = false;
		if (w->listed)
			act(w, zif_addr_device_gone(&w->ifc));
	} else if (message == DEVICE_CAME) {
		w->facts.device = true;
		w->known_index++;
		chance(w);
	} else if (message == IS_THERE) {
		if (!w->listed || !CHECK_FLAG(w->ifc.conf, ZEBRA_IFC_REAL) ||
		    !CHECK_FLAG(w->ifc.conf, ZEBRA_IFC_QUEUED))
			w->ifc = (struct connected){
				.conf = there | (w->ifc.conf & ZEBRA_IFC_CONFIGURED),
				.request = w->ifc.request,
				.request_again = w->ifc.request_again,
				.request_delete = w->ifc.request_delete,
			};
		w->listed = true;
	} else if (w->listed) {
		UNSET_FLAG(w->ifc.conf, there);
		if (!CHECK_FLAG(w->ifc.conf, ZEBRA_IFC_CONFIGURED) && !w->ifc.request)
			ends(w);
	}
}

/* False: the event does nothing here, so what follows it follows without it too. */
static bool happens(struct world *w, int event)
{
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
		if (!w->configured)
			return false;
		w->configured = false;
		act(w, zif_addr_unconfigured(&w->ifc, &w->facts));
		return true;
	case 2:
		if (w->no_device)
			return false;
		mtu_changes(w);
		return true;
	case 3:
		w->facts.shutdown = !w->facts.shutdown;
		chance(w);
		return true;
	case 4:
		if (!w->listed)
			return false;
		chance(w);
		return true;
	case 5:
		if (!w->requests.n)
			return false;
		kernel_acts(w);
		return true;
	case 6:
		/* the dataplane hands on what the kernel tells before what it answers */
		if (!w->answers.n || (w->messages.n && w->messages.at[0] < w->answers.at[0]))
			return false;
		answer_read(w);
		return true;
	case 7:
		if (!w->messages.n)
			return false;
		message_read(w);
		return true;
	case 8:
		/* the answer to a delete: the address is still there */
		if (!w->requests.n || w->requests.item[0] > 0 || !w->has || !device_is_there(w))
			return false;
		put(w, &w->answers, -get(&w->requests));
		w->delete_failed = true;
		return true;
	case 9:
		device_goes_or_comes(w);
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
	if (!w.configured && w.delete_failed) {
		chance(&w);
		settles(&w);
	}
	if (!w.configured)
		return !w.has && !w.listed;
	if (!w.refuses && !w.no_device && !w.facts.shutdown && !w.has)
		return false;

	if (w.no_device)
		device_goes_or_comes(&w);
	if (w.refuses)
		mtu_changes(&w);
	if (w.facts.shutdown) {
		w.facts.shutdown = false;
		chance(&w);
	}
	settles(&w);
	return w.has;
}

/*
 * The kernel refuses the address and then the MTU grows. zebra hears of the MTU in front of
 * the refusal, behind it, or twice in front of it: it asks once more, and once only.
 */
static bool news_and_refusal(void)
{
	static const struct {
		/* events, see happens() */
		int events[8];
		int8_t requests;
	} rows[] = {
		{ { 2, 0, 5, 2, 7, 6 }, 2 },
		{ { 2, 0, 5, 2, 6, 7 }, 2 },
		{ { 2, 0, 5, 2, 2, 2, 7, 7 }, 2 },
	};
	bool ok = true;

	for (unsigned int i = 0; i < array_size(rows); i++) {
		struct world w = { .facts = { .device = true } };

		for (unsigned int n = 0; n < array_size(rows[i].events); n++)
			if (n < 6 || rows[i].events[n])
				ok &= happens(&w, rows[i].events[n]);
		settles(&w);
		ok &= w.has && w.last_request == rows[i].requests && !w.ifc.request &&
		      !w.ifc.request_again;
	}
	return ok;
}

/*
 * Taken out and configured again while the delete is out. The kernel's message that the
 * address is there is older than the delete.
 */
static bool again_over_a_delete(void)
{
	static const int events[] = { 0, 1, 5, 7, 0 };
	struct world w = { .facts = { .device = true } };
	bool ok = true;

	for (unsigned int n = 0; n < array_size(events); n++)
		ok &= happens(&w, events[n]);
	settles(&w);
	return ok && w.has;
}

static unsigned long n_worlds;

/* Every sequence of so many events more, its last one is written to the front of text. */
static bool every_sequence(const struct world *before, int more, char *text)
{
	static const char *const names[N_EVENTS] = {
		"configured",
		"not configured",
		"the MTU shrinks, or grows",
		"shutdown, or not",
		"news of the link",
		"the kernel acts",
		"answer",
		"message",
		"the kernel refuses a delete",
		"the device goes, or comes",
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
	result("news in front of a refusal and behind it", news_and_refusal());
	result("configured again while its delete is out", again_over_a_delete());
	result("every sequence of nine events", every_sequence(&start, 9, text));
	printf("  %lu worlds\n", n_worlds);

	/* the walk finds what it is there for */
	deaf = true;
	result("a zebra that reads no answer is found", !every_sequence(&start, 5, text));
	deaf = false;
	forgetful = true;
	text[0] = '\0';
	result("a zebra that forgets what came meanwhile is found",
	       !every_sequence(&start, 6, text));
	forgetful = false;
	careless = true;
	text[0] = '\0';
	result("a zebra that forgets a refused delete is found", !every_sequence(&start, 6, text));
	return all_ok ? 0 : 1;
}
