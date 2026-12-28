// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How the switch below a segment learns that this node serves a VLAN now
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_teach.h"

static bool same_domain(const struct zevpn_teach_domain *a, const struct zevpn_teach_domain *b)
{
	return a->port == b->port && a->bridge == b->bridge && a->vni == b->vni &&
	       a->instance == b->instance && a->tagged == b->tagged;
}

bool zevpn_teach_seen(const struct zevpn_teach_evi *evi, bool filters,
		      const struct zebra_tc_vlans *open)
{
	uint64_t all = UINT64_MAX;

	if (filters)
		return evi->vid && zebra_tc_vlans_has(open, evi->vid);
	for (unsigned int i = 0; i < ZEBRA_TC_VLAN_WORDS; i++)
		all &= open->w[i];
	return !evi->vid && all == UINT64_MAX;
}

bool zevpn_teach_mac_due(const struct zevpn_teach_mac *mac)
{
	if (mac->at_segment || mac->at_port || mac->route_segment || mac->frozen)
		return false;
	return mac->gateway || mac->local || mac->remote;
}

bool zevpn_teach_serves(const struct zevpn_teach *teach, const struct zevpn_teach_evi *now)
{
	return teach->open && now && now->forwards && same_domain(&teach->domain, &now->domain);
}

void zevpn_teach_closed(struct zevpn_teach *teach)
{
	*teach = (struct zevpn_teach){};
}

bool zevpn_teach_look(struct zevpn_teach *teach, const struct zevpn_teach_evi *now, bool seen)
{
	const bool was = teach->open;

	if (zevpn_teach_serves(teach, now))
		return false;
	zevpn_teach_closed(teach);
	if (!now || !now->forwards || !seen)
		return was;
	*teach = (struct zevpn_teach){
		.open = true,
		.domain = now->domain,
		.round = 1,
		.next = ZEVPN_TEACH_GATEWAYS,
	};
	return true;
}

/* A gateway takes most of the traffic: those of all VLANs come before the first host */
static bool teach_urgent(const struct zevpn_teach *teach)
{
	return teach->next != ZEVPN_TEACH_LIST && !teach->hosts;
}

/* What waits in this slot, of the VLANs whose round runs */
struct waits {
	bool urgent;
	bool hosts;
};

/* The frames that the slot has left for the gateways, or for the hosts */
static uint32_t frames_left(const struct zevpn_teach_pace *pace, const struct waits *waits,
			    bool urgent)
{
	const uint32_t had = urgent ? pace->sent - pace->hosts : pace->hosts;
	uint32_t may = ZEVPN_TEACH_BURST;

	if (urgent && waits->hosts)
		may = ZEVPN_TEACH_BURST - ZEVPN_TEACH_SHARE;
	else if (!urgent && waits->urgent)
		may = ZEVPN_TEACH_SHARE;
	if (pace->sent >= ZEVPN_TEACH_BURST || had >= may)
		return 0;
	return MIN(may - had, ZEVPN_TEACH_BURST - pace->sent);
}

static bool pace_allows(const struct zevpn_teach_pace *pace, const struct waits *waits,
			const struct zevpn_teach *teach)
{
	switch (teach->next) {
	case ZEVPN_TEACH_GATEWAYS:
		return pace->asked < ZEVPN_TEACH_BURST;
	case ZEVPN_TEACH_LIST:
		return pace->looked < ZEVPN_TEACH_LOOKS;
	case ZEVPN_TEACH_LEAD:
	case ZEVPN_TEACH_SEND:
		return frames_left(pace, waits, teach_urgent(teach));
	case ZEVPN_TEACH_NOTHING:
		break;
	}
	return false;
}

static bool teach_runs(const struct zevpn_teach *teach, int64_t now)
{
	return teach->round && teach->due <= now;
}

static struct waits teach_waits(struct zevpn_teach *const all[], unsigned int n, int64_t now)
{
	struct waits waits = {};

	for (unsigned int i = 0; i < n; i++) {
		if (!teach_runs(all[i], now))
			continue;
		if (teach_urgent(all[i]))
			waits.urgent = true;
		else
			waits.hosts = true;
	}
	return waits;
}

/* The next in the round of those that are urgent, or are not, and that the pace allows */
static struct zevpn_teach *teach_pick(struct zevpn_teach *const all[], unsigned int n,
				      struct zevpn_teach_pace *pace, const struct waits *waits,
				      int64_t now, bool urgent)
{
	for (unsigned int i = 0; i < n; i++) {
		const unsigned int at = (pace->turn + i) % n;
		struct zevpn_teach *teach = all[at];

		if (!teach_runs(teach, now) || teach_urgent(teach) != urgent ||
		    !pace_allows(pace, waits, teach))
			continue;
		pace->turn = at + 1;
		return teach;
	}
	return NULL;
}

/* When the first round begins that waits for its time, 0: there is none */
static int64_t teach_due(struct zevpn_teach *const all[], unsigned int n)
{
	int64_t due = 0;

	for (unsigned int i = 0; i < n; i++)
		if (all[i]->round && all[i]->due && (!due || all[i]->due < due))
			due = all[i]->due;
	return due;
}

struct zevpn_teach_job zevpn_teach_next(struct zevpn_teach *const all[], unsigned int n,
					struct zevpn_teach_pace *pace, int64_t now,
					bool (*serves)(const struct zevpn_teach *teach, void *arg),
					void *arg)
{
	struct zevpn_teach_job job = {};
	struct zevpn_teach *teach;
	struct waits waits;

	if (!pace->slot || now - pace->slot >= ZEVPN_TEACH_SLOT)
		*pace = (struct zevpn_teach_pace){ .slot = now, .turn = pace->turn };
	for (;;) {
		waits = teach_waits(all, n, now);
		teach = teach_pick(all, n, pace, &waits, now, true);
		if (!teach)
			teach = teach_pick(all, n, pace, &waits, now, false);
		if (!teach) {
			job.look_at = waits.urgent || waits.hosts ? pace->slot + ZEVPN_TEACH_SLOT
								  : teach_due(all, n);
			return job;
		}
		if (serves(teach, arg))
			break;
		zevpn_teach_closed(teach);
	}
	teach->due = 0;
	job.what = teach->next;
	job.teach = teach;
	job.hosts = teach->hosts;
	switch (job.what) {
	case ZEVPN_TEACH_NOTHING:
		break;
	case ZEVPN_TEACH_GATEWAYS:
		pace->asked++;
		break;
	case ZEVPN_TEACH_LEAD:
		job.count = 1;
		break;
	case ZEVPN_TEACH_LIST:
		job.count = ZEVPN_TEACH_LOOKS - pace->looked;
		break;
	case ZEVPN_TEACH_SEND:
		job.from = teach->at;
		job.count = MIN(teach->count - teach->at,
				frames_left(pace, &waits, teach_urgent(teach)));
		break;
	}
	return job;
}

static void teach_send(struct zevpn_teach *teach, bool hosts, uint32_t count)
{
	teach->next = ZEVPN_TEACH_SEND;
	teach->hosts = hosts;
	teach->count = count;
	teach->at = 0;
}

/* What is behind a list that is through, also one without a MAC */
static void teach_through(struct zevpn_teach *teach, int64_t now)
{
	if (teach->next != ZEVPN_TEACH_SEND || teach->at < teach->count)
		return;
	if (!teach->hosts) {
		teach->next = ZEVPN_TEACH_LIST;
		return;
	}
	teach->hosts = false;
	teach->count = teach->at = 0;
	teach->next = ZEVPN_TEACH_GATEWAYS;
	if (teach->round == ZEVPN_TEACH_ROUNDS) {
		teach->round = 0;
		return;
	}
	teach->round++;
	teach->due = now + ZEVPN_TEACH_AGAIN;
}

void zevpn_teach_gateways(const struct zevpn_teach_job *job, uint32_t count)
{
	teach_send(job->teach, false, count);
	job->teach->next = ZEVPN_TEACH_LEAD;
}

void zevpn_teach_listed(const struct zevpn_teach_job *job, struct zevpn_teach_pace *pace,
			uint32_t looked, bool done, uint32_t hosts, int64_t now)
{
	/* also a part that found nothing to look at is a turn */
	pace->looked += MAX(looked, 1);
	if (!done)
		return;
	teach_send(job->teach, true, hosts);
	teach_through(job->teach, now);
}

void zevpn_teach_sent(const struct zevpn_teach_job *job, struct zevpn_teach_pace *pace,
		      uint32_t done, uint32_t sent, int64_t now)
{
	struct zevpn_teach *teach = job->teach;

	if (job->hosts)
		pace->hosts += sent;
	pace->sent = done < job->count ? ZEVPN_TEACH_BURST : pace->sent + sent;
	if (job->what == ZEVPN_TEACH_SEND)
		teach->at += done;
	else if (done)
		teach->next = ZEVPN_TEACH_SEND;
	teach_through(teach, now);
}
