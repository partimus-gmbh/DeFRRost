// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which router MAC a tunnel endpoint has: every state that the holders of a next
 * hop and the tenants of a single VXLAN device can bring about, every event in
 * each, and that each planted fault is found by them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_nh_mac.c"
#include "zebra/zebra_evpn_nh_stay.c"

#define HOLDERS 3
#define TENANTS 3
#define ROUTES	2
#define KEEP	1

/* What a route says of the router MAC. NOT: there is no route */
enum mac { NOT, ZERO, MAC_A, MAC_B, MAC_C, MACS };

static const struct ethaddr macs[MACS] = {
	[MAC_A] = { .octet = { 2, 0, 0, 0, 0, 0xa } },
	[MAC_B] = { .octet = { 2, 0, 0, 0, 0, 0xb } },
	[MAC_C] = { .octet = { 2, 0, 0, 0, 0, 0xc } },
};

static const char *const mac_names[MACS] = { "-", "zero", "A", "B", "C" };

enum fault {
	NONE,
	/* the holders of a next hop */
	A_HOLDER_LEFT_KEEPS_IT,
	ZERO_LEAVES_THE_OLD_ONE,
	THE_OLDEST_COUNTS,
	A_REPEAT_IS_NEWS,
	NO_SESSION_IS_NEWER,
	THE_SESSION_ALONE_IS_NO_NEWS,
	/* the tenants of a device */
	ONE_THAT_COMES_TAKES_IT,
	ONE_THAT_LEAVES_LEAVES_IT,
	ONE_THAT_GOES_DOWN_LEAVES_IT,
	ONE_THAT_COMES_UP_IS_NOT_SEEN,
	ANOTHER_ROUTER_MAC_IS_NOT_SEEN,
	ONE_THAT_IS_DOWN_COUNTS,
	ALWAYS_THE_FIRST_TENANT,
	THE_LAST_TENANT_IS_NEXT,
	THE_NEXT_ONE_IS_BY_CHANCE,
	NONE_NAMED_HAS_IT_STILL,
	NO_TIME_BEHIND_THE_LAST,
	THE_END_OF_THE_DEVICE_IS_NOT_SEEN,
	THE_DEVICE_GOES_TENANT_BY_TENANT,
	FAULTS,
};

static const char *const fault_names[FAULTS] = {
	"none",
	"a router MAC stays while any holder is left",
	"a holder that names none any more is not heard",
	"the oldest word counts",
	"a repeat is news",
	"the word of an older session counts as much",
	"a newer session that says the same is not heard",
	"a tenant that comes takes the neighbor",
	"a tenant that ends leaves its router MAC",
	"a tenant that goes down leaves its router MAC",
	"a tenant that comes up is not seen",
	"another router MAC of a tenant is not seen",
	"a tenant that is down counts",
	"always the router MAC of the first tenant",
	"the last tenant is the next one",
	"the next tenant is the one that came last",
	"a tenant without a router MAC has the neighbor still",
	"no time behind the last tenant",
	"the end of the device is not seen",
	"a device that goes down has another tenant's router MAC",
};

static enum fault fault;
static int failed;

/* ---- the states that were there ---- */

#define SEEN (1U << 20)

static uint64_t seen[SEEN], queue[SEEN / 2];
static unsigned int queued;

static void found(uint64_t state)
{
	unsigned int at = (state * 0x9e3779b97f4a7c15ULL) >> 44;

	/* 0 is no state */
	for (state++; seen[at]; at = (at + 1) % SEEN)
		if (seen[at] == state)
			return;
	assert(queued < array_size(queue));
	seen[at] = state;
	queue[queued++] = state - 1;
}

static void states_begin(void)
{
	memset(seen, 0, sizeof(seen));
	queued = 0;
}

/* ---- the words of a next hop ---- */

static void say(struct evpn_nh_words *words, struct evpn_nh_word *word, enum mac mac,
		uint32_t session)
{
	const bool same = !memcmp(&word->mac, &macs[mac], ETH_ALEN);

	if (fault == ZERO_LEAVES_THE_OLD_ONE && mac == ZERO)
		return;
	if (fault == NO_SESSION_IS_NEWER)
		session = 1;
	if (fault == THE_SESSION_ALONE_IS_NO_NEWS && same)
		return;
	if (fault == A_REPEAT_IS_NEWS && same)
		evpn_nh_word_end(words, word);
	evpn_nh_word_say(words, word, &macs[mac], session);
}

static enum mac mac_of(const struct ethaddr *mac)
{
	for (enum mac m = MAC_A; m < MACS; m++)
		if (!memcmp(mac, &macs[m], ETH_ALEN))
			return m;
	return ZERO;
}

/* The router MAC of the next hop, which had before. ZERO: none */
static enum mac hop_mac(const struct evpn_nh_words *words, enum mac before, bool holders)
{
	const struct evpn_nh_word *word = evpn_nh_words_first(words), *w;

	if (fault == A_HOLDER_LEFT_KEEPS_IT && !word && holders)
		return before;
	if (fault == THE_OLDEST_COUNTS)
		frr_each (evpn_nh_naming_const, words->naming, w)
			if (word_cmp(w, word) > 0)
				word = w;
	return word ? mac_of(&word->mac) : ZERO;
}

/* What the holders have said. rank: which one was first to say what it says */
struct hop {
	uint8_t mac[HOLDERS], session[HOLDERS], rank[HOLDERS];
};

static uint64_t hop_pack(const struct hop *h)
{
	uint64_t state = 0;

	for (unsigned int i = 0; i < HOLDERS; i++)
		state = state << 7 | h->mac[i] << 4 | h->session[i] << 2 | h->rank[i];
	return state;
}

static struct hop hop_unpack(uint64_t state)
{
	struct hop h;

	for (unsigned int i = HOLDERS; i-- > 0; state >>= 7) {
		h.mac[i] = state >> 4 & 7;
		h.session[i] = state >> 2 & 3;
		h.rank[i] = state & 3;
	}
	return h;
}

/* Those that name a router MAC in the order they did, the others have no place in it */
static void ranks_close(struct hop *h)
{
	uint8_t rank[HOLDERS] = {};

	for (unsigned int i = 0; i < HOLDERS; i++)
		for (unsigned int j = 0; h->mac[i] > ZERO && j < HOLDERS; j++)
			rank[i] += h->mac[j] > ZERO && h->rank[j] < h->rank[i];
	memcpy(h->rank, rank, sizeof(rank));
}

static enum mac hop_should(const struct hop *h)
{
	int best = -1;

	for (int i = 0; i < HOLDERS; i++)
		if (h->mac[i] > ZERO &&
		    (best < 0 || h->session[i] > h->session[best] ||
		     (h->session[i] == h->session[best] && h->rank[i] > h->rank[best])))
			best = i;
	return best < 0 ? ZERO : h->mac[best];
}

/* A holder says something, or ends (NOT). What is wrong behind it, NULL: nothing */
static bool hop_event(struct hop h, unsigned int i, enum mac mac, uint32_t session)
{
	struct evpn_nh_word word[HOLDERS] = {};
	struct evpn_nh_words words[1];
	enum mac before = hop_should(&h), is;
	bool holders = false;

	evpn_nh_words_init(words);
	for (unsigned int rank = 0; rank < HOLDERS; rank++)
		for (unsigned int j = 0; j < HOLDERS; j++)
			if (h.mac[j] != NOT && h.rank[j] == rank)
				evpn_nh_word_say(words, &word[j], &macs[h.mac[j]], h.session[j]);

	if (mac == NOT)
		evpn_nh_word_end(words, &word[i]);
	else
		say(words, &word[i], mac, session);
	if (mac > ZERO && h.mac[i] != mac)
		h.rank[i] = HOLDERS;
	h.mac[i] = mac;
	h.session[i] = mac == NOT ? 0 : session;
	ranks_close(&h);

	for (unsigned int j = 0; j < HOLDERS; j++)
		holders = holders || h.mac[j] != NOT;
	is = hop_mac(words, before, holders);
	for (unsigned int j = 0; j < HOLDERS; j++)
		evpn_nh_word_end(words, &word[j]);
	assert(!evpn_nh_words_first(words));
	evpn_nh_words_fini(words);

	if (is == hop_should(&h)) {
		found(hop_pack(&h));
		return true;
	}
	if (fault == NONE)
		printf("  %s of session %u by holder %u: the next hop has %s and not %s\n",
		       mac_names[mac], session, i, mac_names[is], mac_names[hop_should(&h)]);
	return false;
}

static bool hop_holds(void)
{
	states_begin();
	found(0);
	for (unsigned int head = 0; head < queued; head++)
		for (unsigned int i = 0; i < HOLDERS; i++)
			for (enum mac mac = NOT; mac < MACS; mac++)
				for (uint32_t session = 1; session <= 2; session++)
					if (!hop_event(hop_unpack(queue[head]), i, mac, session))
						return false;
	return true;
}

/* ---- the tenants of a single VXLAN device ---- */

enum device { GONE, DOWN, UP };

/* The last tenant has one route: enough to be the third one */
#define ROUTES_OF(t) ((t) < TENANTS - 1 ? ROUTES : 1)

struct world {
	/* what the routes of each tenant say, and which of two said something new last */
	uint8_t says[TENANTS][ROUTES], newer[TENANTS];
	/* the tenant is up, and has the neighbor */
	bool up[TENANTS], has[TENANTS];
	/* the MAC of the neighbor, NOT: there is none, and the time runs in which it goes */
	uint8_t now;
	bool waits;
	uint8_t device;
};

static uint64_t world_pack(const struct world *w)
{
	uint64_t state = w->now << 3 | w->waits << 2 | w->device;

	for (unsigned int t = 0; t < TENANTS; t++)
		state = state << 9 | w->says[t][0] << 6 | w->says[t][1] << 3 | w->newer[t] << 2 |
			w->up[t] << 1 | w->has[t];
	return state;
}

static struct world world_unpack(uint64_t state)
{
	struct world w = {};

	for (unsigned int t = TENANTS; t-- > 0; state >>= 9) {
		w.says[t][0] = state >> 6 & 7;
		w.says[t][1] = state >> 3 & 7;
		w.newer[t] = state >> 2 & 1;
		w.up[t] = state >> 1 & 1;
		w.has[t] = state & 1;
	}
	w.now = state >> 3;
	w.waits = state >> 2 & 1;
	w.device = state & 3;
	return w;
}

static enum mac tenant_mac(const struct world *w, unsigned int t)
{
	enum mac newest = w->says[t][w->newer[t]], other = w->says[t][!w->newer[t]];

	return newest > ZERO ? newest : other > ZERO ? other : ZERO;
}

/* What zebra has of it */
static struct {
	struct world w;
	struct svd_nh_claims_head claims[1];
	struct svd_nh_claim claim[TENANTS];
	struct svd_nh_stay stay;
	struct ethaddr now;
} z;

static void neighbor_ends(void)
{
	z.w.now = NOT;
	z.w.waits = false;
	z.now = (struct ethaddr){};
}

static void stay(enum svd_nh_event_kind kind)
{
	const struct svd_nh_event ev = {
		.kind = kind,
		.now = kind == SVD_NH_EV_CLOCK ? z.stay.until : SECOND,
		.swept = SECOND,
		.keep = KEEP,
		.device_up = z.w.device == UP && fault != NO_TIME_BEHIND_THE_LAST,
	};

	if (svd_nh_step(&z.stay, &ev) == SVD_NH_DO_END)
		neighbor_ends();
	else
		z.w.waits = !!z.stay.until;
}

static struct ethaddr wish(const struct svd_nh_claim *of)
{
	const struct svd_nh_claim *c, *last = NULL;

	if (fault == ONE_THAT_COMES_TAKES_IT && of && of->up)
		return of->mac;
	if (fault == ALWAYS_THE_FIRST_TENANT)
		return svd_nh_mac_wish(z.claims, &macs[ZERO]);
	if (fault != THE_LAST_TENANT_IS_NEXT && fault != THE_NEXT_ONE_IS_BY_CHANCE)
		return svd_nh_mac_wish(z.claims, &z.now);

	frr_each (svd_nh_claims_const, z.claims, c)
		if (c->up && !memcmp(&c->mac, &z.now, ETH_ALEN))
			return z.now;
	frr_each (svd_nh_claims_const, z.claims, c)
		if (c->up &&
		    (!last || fault == THE_NEXT_ONE_IS_BY_CHANCE || c->tenant > last->tenant))
			last = c;
	return last ? last->mac : z.now;
}

/* The claims have changed, of: by this one. On a device that is down nobody works */
static void settle(const struct svd_nh_claim *of)
{
	if (z.w.device != UP && fault != THE_DEVICE_GOES_TENANT_BY_TENANT)
		return;
	z.now = wish(of);
	z.w.now = mac_of(&z.now);
}

static void release(unsigned int t)
{
	if (!z.w.has[t])
		return;
	z.w.has[t] = false;
	svd_nh_claims_del(z.claims, &z.claim[t]);
	stay(SVD_NH_EV_LEFT);
	if (fault != ONE_THAT_LEAVES_LEAVES_IT && svd_nh_claims_count(z.claims))
		settle(NULL);
}

/* What zebra does behind each word of a tenant's next hop, and when the tenant comes up */
static void look(unsigned int t)
{
	struct svd_nh_claim *claim = &z.claim[t];
	const enum mac mac = tenant_mac(&z.w, t);

	if (mac == ZERO && fault == NONE_NAMED_HAS_IT_STILL &&
	    (z.w.says[t][0] != NOT || z.w.says[t][1] != NOT))
		return;
	if (mac == ZERO || (!z.w.up[t] && mac != z.w.now)) {
		release(t);
		return;
	}
	claim->mac = macs[mac];
	if (!z.w.up[t])
		return;
	if (z.w.has[t] && fault == ANOTHER_ROUTER_MAC_IS_NOT_SEEN)
		return;
	claim->tenant = t + 1;
	claim->up = z.w.up[t];
	if (z.w.now == NOT) {
		z.now = macs[mac];
		z.w.now = mac;
	}
	if (!z.w.has[t]) {
		z.w.has[t] = true;
		svd_nh_claims_add_tail(z.claims, claim);
		stay(SVD_NH_EV_USED);
	}
	settle(claim);
}

static void tenant_up(unsigned int t, bool up)
{
	z.w.up[t] = up;
	if (up) {
		if (fault != ONE_THAT_COMES_UP_IS_NOT_SEEN)
			look(t);
		return;
	}
	if (!z.w.has[t])
		return;
	z.claim[t].up = fault == ONE_THAT_IS_DOWN_COUNTS;
	if (fault != ONE_THAT_GOES_DOWN_LEAVES_IT)
		settle(NULL);
}

enum device_event {
	/* a route comes, says another router MAC or none, or goes */
	ROUTE,
	TENANT_FLIPS = ROUTE + TENANTS * ROUTES * MACS,
	TIME_OVER = TENANT_FLIPS + TENANTS,
	DEVICE_DOWN,
	DEVICE_ENDS,
	DEVICE_COMES,
	EVENTS,
};

/* false: it can not come now */
static bool event_run(unsigned int event)
{
	unsigned int t, route;
	enum mac mac;

	if (event < TENANT_FLIPS) {
		t = event / (ROUTES * MACS);
		route = event / MACS % ROUTES;
		mac = event % MACS;
		if (route >= ROUTES_OF(t))
			return false;
		if (z.w.says[t][route] != mac && mac > ZERO)
			z.w.newer[t] = route;
		z.w.says[t][route] = mac;
		look(t);
		return true;
	}
	if (event < TIME_OVER) {
		t = event - TENANT_FLIPS;
		if (z.w.device != UP)
			return false;
		tenant_up(t, !z.w.up[t]);
		return true;
	}
	switch (event) {
	case TIME_OVER:
		if (!z.w.waits)
			return false;
		stay(SVD_NH_EV_CLOCK);
		return true;
	case DEVICE_COMES:
		if (z.w.device == UP)
			return false;
		z.w.device = UP;
		return true;
	case DEVICE_DOWN:
		if (z.w.device != UP)
			return false;
		z.w.device = DOWN;
		for (t = 0; t < TENANTS; t++)
			tenant_up(t, false);
		if (z.w.now != NOT)
			stay(SVD_NH_EV_DEVICE_ENDS);
		return true;
	case DEVICE_ENDS:
		if (z.w.device == GONE)
			return false;
		z.w.device = GONE;
		for (t = 0; t < TENANTS && fault != THE_END_OF_THE_DEVICE_IS_NOT_SEEN; t++)
			release(t);
		for (t = 0; t < TENANTS; t++)
			tenant_up(t, false);
		if (z.w.now != NOT)
			stay(SVD_NH_EV_DEVICE_ENDS);
		return true;
	}
	assert(!"no event");
}

/* What is wrong with it behind an event on b, NULL: nothing */
static const char *judge(const struct world *b, unsigned int event)
{
	const struct world *w = &z.w;
	bool any = false, named = false, was_named = false, used = false;
	enum mac first = NOT, mac;

	for (unsigned int t = 0; t < TENANTS; t++) {
		mac = tenant_mac(w, t);
		used = used || w->has[t];
		if (w->has[t] && w->device == GONE)
			return "a tenant has a neighbor on a device that is gone";
		if (w->has[t] && mac == ZERO)
			return "a tenant without a router MAC has the neighbor";
		if (w->has[t] &&
		    svd_nh_claim_loses(&z.claim[t], &z.now) != (w->up[t] && mac != w->now))
			return "it is not said right whose router MAC is not there";
		if (!w->up[t] || mac == ZERO)
			continue;
		if (!w->has[t])
			return "a tenant that is up has no neighbor";
		any = true;
		named = named || mac == w->now;
		if (first == NOT)
			first = mac;
		if (mac == b->now) {
			was_named = true;
			if (b->up[t] && tenant_mac(b, t) == mac && w->now != b->now)
				return "a tenant that works loses its router MAC";
		}
	}
	if (any && !named)
		return "the neighbor has a router MAC that no tenant names";
	if (any && b->now != NOT && !was_named && w->now != first)
		return "the next router MAC is not that of the first tenant";
	if (!any && w->now != NOT && b->now != NOT && w->now != b->now)
		return "a tenant that is down has changed the neighbor";
	if (b->now != NOT && w->now == NOT && event != TIME_OVER && w->device == UP)
		return "the neighbor goes with its last user, a route in the kernel may need it";
	if (used && w->now == NOT)
		return "a tenant has a neighbor that is not there";
	if (w->now != NOT && !used && !w->waits)
		return "a neighbor of nobody stays for ever";
	if (w->now != NOT && w->device == GONE)
		return "a neighbor outlives its device";
	return NULL;
}

static void world_make(const struct world *w)
{
	z.w = *w;
	z.now = macs[w->now];
	z.stay = (struct svd_nh_stay){};
	svd_nh_claims_init(z.claims);
	for (unsigned int t = 0; t < TENANTS; t++) {
		if (!w->has[t])
			continue;
		z.claim[t] = (struct svd_nh_claim){
			.tenant = t + 1,
			.mac = macs[tenant_mac(w, t)],
			.up = w->up[t],
		};
		svd_nh_claims_add_tail(z.claims, &z.claim[t]);
		z.stay.users++;
	}
	if (w->waits)
		z.stay.until = z.stay.least = (1 + KEEP + SVD_NH_STAYS_BEHIND) * SECOND;
}

static void world_end(void)
{
	while (svd_nh_claims_pop(z.claims))
		;
	svd_nh_claims_fini(z.claims);
	/* the order counts for two routes that each name a router MAC and not the same */
	for (unsigned int t = 0; t < TENANTS; t++)
		if (z.w.says[t][0] <= ZERO || z.w.says[t][1] <= ZERO ||
		    z.w.says[t][0] == z.w.says[t][1])
			z.w.newer[t] = 0;
}

static bool device_holds(void)
{
	struct world b;
	const char *wrong;

	states_begin();
	found(0);
	for (unsigned int head = 0; head < queued; head++) {
		b = world_unpack(queue[head]);
		for (unsigned int event = 0; event < EVENTS; event++) {
			world_make(&b);
			wrong = event_run(event) ? judge(&b, event) : NULL;
			world_end();
			if (!wrong) {
				found(world_pack(&z.w));
				continue;
			}
			if (fault == NONE)
				printf("  event %u: %s\n", event, wrong);
			return false;
		}
	}
	return true;
}

/* ---- */

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed += !ok;
}

int main(void)
{
	char name[128];
	bool ok;

	ok = hop_holds();
	printf("%u states of a next hop\n", queued);
	check("every event in every state of a next hop's holders", ok && queued > 2000);
	ok = device_holds();
	printf("%u states of a device\n", queued);
	check("every event in every state of a device's tenants", ok && queued > 200000);
	for (fault = NONE + 1; fault < FAULTS; fault++) {
		snprintfrr(name, sizeof(name), "fault, %s", fault_names[fault]);
		check(name, !(fault < ONE_THAT_COMES_TAKES_IT ? hop_holds() : device_holds()));
	}
	return !!failed;
}
