// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The distance of a family, committed through the model: zebra is given
 * the routes of that family again (bgp_zebra_announce_table()), once per
 * commit that changes the distance, with the new distances in place at the
 * call, and not at all for a commit that leaves it as it was. The cases,
 * in IPv4 unicast of the default instance: set, given again, changed in
 * one value, removed (the defaults, held as 0), removed again; then set in
 * IPv6 unicast, which leaves IPv4 unicast alone.
 *
 * The stand-in of bgp_zebra_announce_table() records each call with its
 * family and the distances of that family at the call, and does nothing
 * else.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_zebra.h"

#include "test_bgp_model_process.h"

#define CALLS_KEPT 8

struct announce_call {
	afi_t afi;
	safi_t safi;
	uint8_t ebgp, ibgp, local;
};

static struct announce_call calls[CALLS_KEPT];
static int ncalls;
static int failed;

void __wrap_bgp_zebra_announce_table(struct bgp *bgp, afi_t afi, safi_t safi);
void __wrap_bgp_zebra_announce_table(struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (ncalls < CALLS_KEPT)
		calls[ncalls] = (struct announce_call){
			.afi = afi,
			.safi = safi,
			.ebgp = bgp->distance_ebgp[afi][safi],
			.ibgp = bgp->distance_ibgp[afi][safi],
			.local = bgp->distance_local[afi][safi],
		};
	ncalls++;
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed!");
	if (!ok)
		failed = 1;
}

/* Commit the default instance with the families' members af ("" none). */
static void commit(const char *af)
{
	char text[1024];

	snprintf(text, sizeof(text),
		 "{\"frr-services:services\":{\"l3vpn\":[{\"name\":\"default\","
		 "\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"router-id\":\"10.0.0.1\"%s%s%s}}]}}",
		 af[0] ? ",\"address-family\":{" : "", af, af[0] ? "}" : "");
	ncalls = 0;
	if (!model_committed(text)) {
		printf("the commit refused: %s\n", model_refusal());
		exit(2);
	}
}

#define DISTANCE(family, e, i, l)                                                                 \
	"\"" family "\":{\"distance\":{\"external\":" #e ",\"internal\":" #i ",\"local\":" #l "}}"

/* One call, for afi and safi, with these distances in place. */
static bool one_call(afi_t afi, safi_t safi, uint8_t ebgp, uint8_t ibgp, uint8_t local)
{
	return ncalls == 1 && calls[0].afi == afi && calls[0].safi == safi &&
	       calls[0].ebgp == ebgp && calls[0].ibgp == ibgp && calls[0].local == local;
}

int main(void)
{
	struct bgp *bgp;

	model_process_startup();
	commit("");
	bgp = bgp_get_default();
	assert(bgp);

	commit(DISTANCE("ipv4-unicast", 30, 40, 50));
	check("distance 30 40 50 set: IPv4 unicast given to zebra once, with 30 40 50",
	      one_call(AFI_IP, SAFI_UNICAST, 30, 40, 50));

	commit(DISTANCE("ipv4-unicast", 30, 40, 50));
	check("distance 30 40 50 given again: nothing given to zebra", ncalls == 0);

	commit(DISTANCE("ipv4-unicast", 30, 40, 51));
	check("distance 30 40 51, one value changed: IPv4 unicast given to zebra once, with 30 40 51",
	      one_call(AFI_IP, SAFI_UNICAST, 30, 40, 51));

	commit("");
	check("distance removed: IPv4 unicast given to zebra once, with the defaults (0 0 0)",
	      one_call(AFI_IP, SAFI_UNICAST, 0, 0, 0));

	commit("");
	check("distance removed again: nothing given to zebra", ncalls == 0);

	commit(DISTANCE("ipv6-unicast", 30, 40, 50));
	check("distance 30 40 50 in IPv6 unicast: IPv6 unicast given to zebra once, with 30 40 50",
	      one_call(AFI_IP6, SAFI_UNICAST, 30, 40, 50));
	check("distance 30 40 50 in IPv6 unicast: IPv4 unicast keeps the defaults",
	      bgp->distance_ebgp[AFI_IP][SAFI_UNICAST] == 0 &&
		      bgp->distance_ibgp[AFI_IP][SAFI_UNICAST] == 0 &&
		      bgp->distance_local[AFI_IP][SAFI_UNICAST] == 0);

	commit("");
	model_process_shutdown();
	return failed;
}
