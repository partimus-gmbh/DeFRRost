// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Which families of an IP-VRF are sources of its IP prefix routes: the
 * unicast family of the address family it advertises, in either mode (the
 * best path, or every path under gateway-ip), and the VPN family where it
 * advertises VPN routes. A path of another SAFI of the same AFI (multicast,
 * labeled unicast, flowspec) arrives through the same code and is never
 * one, whatever is advertised.
 */

#include <zebra.h>

#include "prefix.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"

static int failed;

static void check(const char *name, bool got, bool want)
{
	bool ok = got == want;

	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* the SAFIs of an address family besides unicast and VPN */
static const safi_t others[] = { SAFI_MULTICAST, SAFI_LABELED_UNICAST, SAFI_FLOWSPEC };

static void family(struct bgp *bgp_vrf, afi_t afi, uint16_t best, uint16_t gw_ip, const char *name)
{
	uint16_t *flags = &bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN];
	char text[160];
	bool any;

	*flags = best;
	snprintfrr(text, sizeof(text), "%s unicast, best path: a source", name);
	check(text, advertise_type5_routes_bestpath(bgp_vrf, afi, SAFI_UNICAST), true);
	any = false;
	for (size_t i = 0; i < array_size(others); i++)
		any |= advertise_type5_routes_bestpath(bgp_vrf, afi, others[i]) ||
		       advertise_type5_routes_multipath(bgp_vrf, afi, others[i]);
	snprintfrr(text, sizeof(text), "%s, best path: no other SAFI a source", name);
	check(text, any, false);

	*flags = best | gw_ip;
	snprintfrr(text, sizeof(text), "%s unicast, gateway-ip: every path a source", name);
	check(text, advertise_type5_routes_multipath(bgp_vrf, afi, SAFI_UNICAST), true);
	any = false;
	for (size_t i = 0; i < array_size(others); i++)
		any |= advertise_type5_routes_bestpath(bgp_vrf, afi, others[i]) ||
		       advertise_type5_routes_multipath(bgp_vrf, afi, others[i]);
	snprintfrr(text, sizeof(text), "%s, gateway-ip: no other SAFI a source", name);
	check(text, any, false);
	*flags = 0;
}

int main(int argc, char **argv)
{
	static struct bgp bgp_vrf;
	uint16_t *flags = &bgp_vrf.af_flags[AFI_L2VPN][SAFI_EVPN];

	bgp_vrf.l3vni = 4001;
	family(&bgp_vrf, AFI_IP, BGP_L2VPN_EVPN_ADV_IPV4_UNICAST,
	       BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP, "ipv4");
	family(&bgp_vrf, AFI_IP6, BGP_L2VPN_EVPN_ADV_IPV6_UNICAST,
	       BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP, "ipv6");

	*flags = BGP_L2VPN_EVPN_ADV_IPV4_VPN;
	check("ipv4 vpn: a source",
	      advertise_type5_routes_bestpath(&bgp_vrf, AFI_IP, SAFI_MPLS_VPN), true);
	check("ipv4 vpn advertised: unicast and multicast no source",
	      advertise_type5_routes_bestpath(&bgp_vrf, AFI_IP, SAFI_UNICAST) ||
		      advertise_type5_routes_bestpath(&bgp_vrf, AFI_IP, SAFI_MULTICAST),
	      false);
	*flags = 0;
	return failed;
}
