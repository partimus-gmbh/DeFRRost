// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How long the neighbor of a tunnel endpoint stays on a single VXLAN device:
 * every order of events, and that each planted fault is found by them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_nh_stay.c"

#define DEPTH	   7
#define KEEP_LONG  180
#define KEEP_SHORT 1

/* What the neighbor goes through */
enum event {
	/* a tenant's next hop comes, and one goes */
	USED,
	LEFT,
	/* one goes, and the kernel does not let its route go */
	LEFT_REFUSED,
	/* the kernel has the row of an earlier zebra */
	FOUND,
	/* the keep-time is set to its other value, by the first configuration too */
	OTHER_KEEP,
	/* the first configuration is read. Tenants and routes can come before that is said */
	CONFIG_READ,
	/* the routes of the earlier zebra are swept, and the kernel does not let one go */
	SWEPT,
	/* zebra ends without a word, another one starts. What is in the kernel stays there */
	RESTART,
	DEVICE_DOWN,
	DEVICE_UP,
	/* time passes, and the timer looks */
	A_SECOND,
	THE_KEEP_TIME,
	THE_SECONDS_BEHIND,
	EVENTS,
};

static const char *const event_names[EVENTS] = {
	"used",
	"left",
	"left, route refused",
	"found",
	"other keep-time",
	"configuration read",
	"swept",
	"restart",
	"down",
	"up",
	"1 s",
	"keep s",
	"10 s",
};

/* The faults that can be planted, and the function without one */
enum fault {
	NONE,
	NO_TIME_AT_ALL,
	NO_SECONDS_BEHIND,
	A_USER_DOES_NOT_END_THE_TIME,
	A_USER_IS_NOT_COUNTED,
	THE_FIRST_THAT_LEAVES_STARTS_IT,
	THE_NEW_KEEP_TIME_COUNTS,
	THE_LAST_THAT_LEAVES_COUNTS_ALONE,
	THE_DEVICE_CHANGES_NOTHING_FOR_ONE_IN_USE,
	A_SECOND_EARLY,
	A_SECOND_LATE,
	NEVER_OVER,
	FOUND_FROM_THE_LOOK_ON,
	FOUND_FROM_THE_BOOT_ON,
	FOUND_BEFORE_THE_SWEEP,
	FOUND_AFTER_THE_SWEEP_WAITS_FOR_ONE,
	THE_SWEEP_IS_NOT_HEARD,
	FOUND_IS_NOT_KEPT,
	FOUND_ENDS_A_USE,
	FOUND_KEEPS_THE_FIRST_TIME,
	THE_CONFIGURATION_MAKES_IT_SHORTER,
	THE_CONFIGURATION_TAKES_EACH,
	THE_ORIGIN_OUTLIVES_A_USE,
	THE_ORIGIN_IS_NOT_KEPT,
	A_DEVICE_THAT_IS_DOWN_STARTS_IT,
	THE_DEVICE_LEAVES_IT,
	THE_DEVICE_LEAVES_ONE_WITHOUT_A_TIME,
	THE_DEVICE_TAKES_ONE_IN_USE,
	THE_END_IS_NOT_SAID,
	THE_NEW_USER_IS_NOT_SAID,
	FAULTS,
};

static const char *const fault_names[FAULTS] = {
	"none",
	"no time runs",
	"the keep-time alone",
	"a user does not end the time",
	"a user is not counted",
	"the first that leaves starts the time",
	"a running time follows the keep-time",
	"the last that leaves counts alone",
	"the device changes nothing for one that is used",
	"over a second early",
	"over a second late",
	"never over",
	"a found one counts from the look on",
	"a found one counts from the boot on",
	"a found one does not wait for the sweep",
	"a found one waits for a sweep that was",
	"a found one does not hear of the sweep",
	"a found one goes at once",
	"a found one that is used waits",
	"a found one does not hear of the configuration",
	"the configuration makes the time shorter",
	"the configuration begins the time of one that was left anew",
	"one that was used is a found one still",
	"a found one is one that was left",
	"a device that is down starts the time",
	"the time outlives the device",
	"one without a time outlives the device",
	"the device takes one that is used",
	"the end is not said",
	"the end of the time is not said",
};

/* What is so, told by the events alone */
static struct {
	struct svd_nh_stay stay;
	/* the table of zebra has it, and its queue of those that wait */
	bool there, queued;

	/* swept: when the routes of the earlier zebra were, 0: not yet */
	int64_t now, swept;
	uint32_t keep;
	bool device_up, configured;
	uint32_t users;
	/* the promise: it is there until then, and no longer. 0: none runs */
	int64_t until;
	/* the latest time that one of those that left can need it for a route */
	int64_t least;
	/* nobody has used it since this zebra started */
	bool inherited;
	/* the kernel's route by it, that is no tenant's any more, and when its object goes */
	int64_t route_until;
	/* of the last call, for a fault */
	uint32_t keep_then;
} is;

static enum svd_nh_do step(enum fault fault, struct svd_nh_stay *stay,
			   const struct svd_nh_event *event)
{
	const struct svd_nh_stay had = *stay;
	struct svd_nh_event ev = *event;
	enum svd_nh_do todo;

	switch (fault) {
	case NO_TIME_AT_ALL:
		ev.device_up = false;
		break;
	case NO_SECONDS_BEHIND:
		if (ev.kind == SVD_NH_EV_LEFT)
			ev.now -= SVD_NH_STAYS_BEHIND * SECOND;
		break;
	case THE_FIRST_THAT_LEAVES_STARTS_IT:
		if (ev.kind == SVD_NH_EV_LEFT && had.users > 1) {
			stay->users--;
			return waits_until(stay, &ev, end_from(&ev, ev.now));
		}
		break;
	case THE_NEW_KEEP_TIME_COUNTS:
		if (stay->until)
			stay->until += ((int64_t)ev.keep - is.keep_then) * SECOND;
		is.keep_then = ev.keep;
		break;
	case THE_LAST_THAT_LEAVES_COUNTS_ALONE:
		if (ev.kind == SVD_NH_EV_LEFT)
			stay->least = 0;
		break;
	case THE_DEVICE_CHANGES_NOTHING_FOR_ONE_IN_USE:
		if (ev.kind == SVD_NH_EV_DEVICE_ENDS && had.users)
			return SVD_NH_DO_NOTHING;
		break;
	case A_SECOND_EARLY:
		if (ev.kind == SVD_NH_EV_CLOCK)
			ev.now += SECOND;
		break;
	case A_SECOND_LATE:
		if (ev.kind == SVD_NH_EV_CLOCK)
			ev.now -= SECOND;
		break;
	case NEVER_OVER:
		if (ev.kind == SVD_NH_EV_CLOCK)
			return SVD_NH_DO_NOTHING;
		break;
	case FOUND_FROM_THE_LOOK_ON:
		ev.swept = ev.swept ? ev.now : 0;
		break;
	case FOUND_FROM_THE_BOOT_ON:
		ev.swept = ev.swept ? 1 : 0;
		break;
	case FOUND_BEFORE_THE_SWEEP:
		if (ev.kind == SVD_NH_EV_FOUND && !ev.swept)
			ev.swept = ev.now;
		break;
	case FOUND_AFTER_THE_SWEEP_WAITS_FOR_ONE:
		if (ev.kind == SVD_NH_EV_FOUND)
			ev.swept = 0;
		break;
	case THE_SWEEP_IS_NOT_HEARD:
		if (ev.kind == SVD_NH_EV_SWEPT)
			return SVD_NH_DO_NOTHING;
		break;
	case THE_CONFIGURATION_MAKES_IT_SHORTER:
		if (ev.kind == SVD_NH_EV_CONFIG_READ && had.inherited)
			stay->least = 0;
		break;
	case THE_DEVICE_LEAVES_ONE_WITHOUT_A_TIME:
		if (ev.kind == SVD_NH_EV_DEVICE_ENDS && !had.users && !had.until)
			return SVD_NH_DO_NOTHING;
		break;
	case FOUND_IS_NOT_KEPT:
		if (ev.kind == SVD_NH_EV_FOUND)
			return SVD_NH_DO_END;
		break;
	case FOUND_ENDS_A_USE:
		if (ev.kind == SVD_NH_EV_FOUND)
			return waits_until(stay, &ev, end_from(&ev, ev.now));
		break;
	case FOUND_KEEPS_THE_FIRST_TIME:
		if (ev.kind == SVD_NH_EV_CONFIG_READ)
			return SVD_NH_DO_NOTHING;
		break;
	case THE_CONFIGURATION_TAKES_EACH:
		stay->inherited |= !!had.until;
		break;
	case A_DEVICE_THAT_IS_DOWN_STARTS_IT:
		ev.device_up = true;
		break;
	case THE_DEVICE_LEAVES_IT:
		if (ev.kind == SVD_NH_EV_DEVICE_ENDS)
			return SVD_NH_DO_NOTHING;
		break;
	case THE_DEVICE_TAKES_ONE_IN_USE:
		if (ev.kind == SVD_NH_EV_DEVICE_ENDS && had.users)
			return SVD_NH_DO_END;
		break;
	case NONE:
	case THE_ORIGIN_OUTLIVES_A_USE:
	case THE_ORIGIN_IS_NOT_KEPT:
	case A_USER_DOES_NOT_END_THE_TIME:
	case A_USER_IS_NOT_COUNTED:
	case THE_END_IS_NOT_SAID:
	case THE_NEW_USER_IS_NOT_SAID:
	case FAULTS:
		break;
	}
	todo = svd_nh_step(stay, &ev);
	if (fault == A_USER_DOES_NOT_END_THE_TIME && ev.kind == SVD_NH_EV_USED && had.until) {
		stay->until = had.until;
		return SVD_NH_DO_NOTHING;
	}
	if (fault == THE_ORIGIN_OUTLIVES_A_USE && had.inherited && todo != SVD_NH_DO_END)
		stay->inherited = true;
	if (fault == THE_ORIGIN_IS_NOT_KEPT)
		stay->inherited = false;
	if (fault == A_USER_IS_NOT_COUNTED && ev.kind == SVD_NH_EV_USED && had.users)
		stay->users = had.users;
	if ((fault == THE_END_IS_NOT_SAID && todo == SVD_NH_DO_END) ||
	    (fault == THE_NEW_USER_IS_NOT_SAID && todo == SVD_NH_DO_WAIT_NO_MORE))
		return SVD_NH_DO_NOTHING;
	return todo;
}

static bool say;
static enum event row[DEPTH];
static unsigned int length;

static bool wrong(const char *what)
{
	if (!say)
		return false;
	printf("  %s, after", what);
	for (unsigned int i = 0; i < length; i++)
		printf(" %s%s", event_names[row[i]], i + 1 < length ? "," : "\n");
	return false;
}

/* As the caller does it */
static bool told(enum fault fault, enum svd_nh_event_kind kind)
{
	const struct svd_nh_event ev = {
		.kind = kind,
		.now = is.now,
		.swept = is.swept,
		.keep = is.keep,
		.device_up = is.device_up,
	};
	struct svd_nh_stay fresh = {};
	const bool had = is.there;

	/* they ask those that zebra has */
	if ((kind == SVD_NH_EV_CLOCK || kind == SVD_NH_EV_DEVICE_ENDS ||
	     kind == SVD_NH_EV_CONFIG_READ || kind == SVD_NH_EV_SWEPT) &&
	    !had)
		return true;
	if (!had)
		is.stay = fresh;
	is.there = true;
	switch (step(fault, &is.stay, &ev)) {
	case SVD_NH_DO_NOTHING:
		break;
	case SVD_NH_DO_WAIT:
		if (is.stay.until <= is.now)
			return wrong("it waits for the past");
		is.queued = true;
		break;
	case SVD_NH_DO_WAIT_NO_MORE:
		if (!is.queued)
			return wrong("it waits no more and did not wait");
		is.queued = false;
		break;
	case SVD_NH_DO_END:
		is.there = is.queued = false;
		break;
	}
	return true;
}

/* As long behind the sweep as behind a user, and never shorter than said before */
static void inherited_until(void)
{
	is.least = MAX(is.least, is.swept + (is.keep + 10LL) * SECOND);
	is.until = is.least > is.now ? is.least : 0;
}

static bool happens(enum fault fault, enum event event)
{
	switch (event) {
	case USED:
		is.users++;
		is.until = 0;
		is.inherited = false;
		return told(fault, SVD_NH_EV_USED);
	case LEFT:
	case LEFT_REFUSED:
		if (is.device_up) {
			is.least = MAX(is.least, is.now + (is.keep + 10LL) * SECOND);
			if (event == LEFT_REFUSED)
				is.route_until = MAX(is.route_until, is.now + is.keep * SECOND);
		}
		if (!--is.users && is.device_up)
			is.until = is.least;
		return told(fault, SVD_NH_EV_LEFT);
	case FOUND:
		/* one that zebra knows of is not found, and nothing changes if it is said */
		if (is.there)
			return told(fault, SVD_NH_EV_FOUND);
		is.inherited = true;
		if (is.swept)
			inherited_until();
		return told(fault, SVD_NH_EV_FOUND);
	case OTHER_KEEP:
		is.keep = is.keep == KEEP_LONG ? KEEP_SHORT : KEEP_LONG;
		return true;
	case CONFIG_READ:
		is.configured = true;
		if (is.inherited && is.until)
			inherited_until();
		return told(fault, SVD_NH_EV_CONFIG_READ);
	case SWEPT:
		is.swept = is.now;
		if (is.inherited) {
			is.route_until = is.now + is.keep * SECOND;
			inherited_until();
		}
		return told(fault, SVD_NH_EV_SWEPT);
	case RESTART:
		is.stay = (struct svd_nh_stay){};
		is.there = is.queued = is.configured = is.inherited = false;
		is.users = 0;
		/* zebra takes the routes and next hop objects of the one before away */
		is.until = is.least = is.route_until = 0;
		is.keep = KEEP_LONG;
		is.swept = 0;
		return true;
	case DEVICE_DOWN:
		is.device_up = false;
		is.until = is.least = is.route_until = 0;
		is.inherited = false;
		return told(fault, SVD_NH_EV_DEVICE_ENDS);
	case DEVICE_UP:
		is.device_up = true;
		return true;
	case A_SECOND:
		is.now += SECOND;
		break;
	case THE_KEEP_TIME:
		is.now += is.keep * SECOND;
		break;
	case THE_SECONDS_BEHIND:
		is.now += 10 * SECOND;
		break;
	case EVENTS:
		assert(!"no event");
	}
	if (is.until && is.until <= is.now)
		is.until = 0;
	if (is.route_until && is.route_until <= is.now)
		is.route_until = 0;
	return told(fault, SVD_NH_EV_CLOCK);
}

static bool can(enum event event)
{
	switch (event) {
	case USED:
		return is.users < 3;
	case CONFIG_READ:
		return !is.configured;
	case SWEPT:
		return !is.swept;
	case LEFT:
		return is.users;
	case LEFT_REFUSED:
		return is.users && is.device_up;
	case FOUND:
	case DEVICE_DOWN:
		return is.device_up;
	case DEVICE_UP:
		return !is.device_up;
	case OTHER_KEEP:
	case RESTART:
	case A_SECOND:
	case THE_KEEP_TIME:
	case THE_SECONDS_BEHIND:
	case EVENTS:
		break;
	}
	return true;
}

static bool holds(void)
{
	const uint32_t left = is.there ? svd_nh_left(&is.stay, is.now) : 0;
	/* the routes of the earlier zebra forward by it */
	const bool old = is.inherited && !is.swept;

	if (is.users && !is.there)
		return wrong("a tenant uses it and it is not there");
	if (is.route_until && !is.there)
		return wrong("the kernel has a route by it and it is not there");
	if (old && !is.there)
		return wrong("the routes of the earlier zebra go by it and it is not there");
	if (!is.users && is.until && !is.there)
		return wrong("its time is not over and it is not there");
	if (!is.users && !is.until && !old && is.there)
		return wrong("nobody uses it, no time runs, and it is there");
	if (is.there && is.stay.users != is.users)
		return wrong("the users are not counted");
	if (is.queued != (is.there && !is.users && !old))
		return wrong("the queue has another idea of who waits");
	if (left != (is.until ? (is.until - is.now) / SECOND : 0))
		return wrong("it stays for another time than is said");
	return true;
}

/* True: each promise held after each event of each order */
static bool every_order(enum fault fault, unsigned int depth, unsigned long *orders)
{
	const __typeof__(is) before = is;

	for (enum event event = 0; event < EVENTS; event++) {
		if (!can(event))
			continue;
		row[length++] = event;
		++*orders;
		if (!happens(fault, event) || !holds() ||
		    (length < depth && !every_order(fault, depth, orders)))
			return false;
		length--;
		is = before;
	}
	return true;
}

static bool all_hold(enum fault fault, unsigned int depth, unsigned long *orders)
{
	length = 0;
	memset(&is, 0, sizeof(is));
	is.now = 1000 * SECOND;
	is.keep = KEEP_LONG;
	is.device_up = true;
	return every_order(fault, depth, orders);
}

/*
 * A limit: the first configuration has a longer keep-time and comes when the time by the
 * default is over. Nothing is there any more that could stay longer.
 */
static bool configuration_too_late(void)
{
	const int64_t swept = 5 * SECOND, over = swept + (180 + SVD_NH_STAYS_BEHIND) * SECOND;
	struct svd_nh_stay stay = {};
	struct svd_nh_event ev = { .kind = SVD_NH_EV_FOUND, .device_up = true, .keep = 180 };
	bool good = svd_nh_step(&stay, &ev) == SVD_NH_DO_NOTHING;

	ev.kind = SVD_NH_EV_SWEPT;
	ev.now = ev.swept = swept;
	good &= svd_nh_step(&stay, &ev) == SVD_NH_DO_WAIT && stay.until == over;
	ev.kind = SVD_NH_EV_CLOCK;
	ev.now = over - 1;
	good &= svd_nh_step(&stay, &ev) == SVD_NH_DO_NOTHING;
	ev.now = over;
	good &= svd_nh_step(&stay, &ev) == SVD_NH_DO_END;
	ev.kind = SVD_NH_EV_CONFIG_READ;
	ev.keep = 300;
	return good && svd_nh_step(&stay, &ev) == SVD_NH_DO_NOTHING && !stay.until;
}

int main(int argc, char **argv)
{
	unsigned long orders = 0;
	int failed = 0;
	bool good;

	say = true;
	good = all_hold(NONE, DEPTH, &orders);
	printf("  %lu orders\n", orders);
	printf("every order of %d events: %s\n", DEPTH, good ? "OK" : "failed");
	failed |= !good;
	say = false;
	for (enum fault fault = NONE + 1; fault < FAULTS; fault++) {
		good = !all_hold(fault, DEPTH, &orders);
		printf("fault, %s: %s\n", fault_names[fault], good ? "OK" : "failed");
		failed |= !good;
	}
	good = configuration_too_late();
	printf("the configuration comes behind the time of a found one: %s\n",
	       good ? "OK" : "failed");
	failed |= !good;
	return failed;
}
