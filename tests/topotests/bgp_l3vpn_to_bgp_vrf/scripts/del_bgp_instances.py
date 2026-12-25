from lib.lutil import luResult
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.topogen import get_topogen

# The VRFs of a router with a BGP instance. All of them leak through the VPN
# table of the default instance, which goes last: it cannot go before them.
vrfs = {
    "r1": ["r1-cust1", "r1-cust4", "r1-cust5"],
    "r2": [],
    "r3": ["r3-cust1"],
    "r4": ["r4-cust2", "r4-cust1"],
}
for rtr, names in vrfs.items():
    router = get_topogen().gears[rtr]
    for name in names + ["default"]:
        edits_ok(router, [("delete", vrf_xpath(name, "/frr-bgp:bgp"), None)])
    left = router.vtysh_cmd("show bgp vrfs json", isjson=True).get("vrfs", {})
    luResult(rtr, not left, "Cleared bgp instances")
