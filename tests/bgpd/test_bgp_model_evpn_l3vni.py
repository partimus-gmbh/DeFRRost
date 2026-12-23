# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelEvpnL3vni(frrtest.TestMultiOut):
    program = "./test_bgp_model_evpn_l3vni"


# The checks in the order the program prints them.
for check in [
    "the first commit asks one full replay, RED holds no L3VNI",
    "zebra's add of the L3VNI publishes it",
    "an add with another VRR MAC and SVI MAC moves both",
    "zebra's delete takes the L3VNI from RED",
    "a commit after the delete asks the IP-VRF's replay",
    "only the DONE of its own request ends the IP-VRF's pending replay",
    "RED's VRF away takes the L3VNI",
    "RED's VRF back asks the IP-VRF's replay",
    "an add of an L3VNI not declared is dropped and logged",
    "a delete of an L3VNI not declared changes and logs nothing",
    "zebra connected again marks both instances and asks one full replay, RED keeps the L3VNI",
    "zebra's add takes RED's mark, the echo leaves the L3VNI",
    "the echo of a replay without the add takes the L3VNI and the mark",
    "a commit after that asks no replay, zebra has no device",
    "after a connect a delete and an add before the echo leave the L3VNI",
    "the echo logs the L3VNI gone with the old zebra once",
    "every full replay without the add logs that zebra has no device",
    "debugging of a prefix logs the dropped add and the missing device, not the L3VNI gone",
    "a delete naming RED's new VRF id leaves the L3VNI with the instance",
    "the delete naming the instance's VRF id then takes it, a commit asks no replay",
    "after a connect an add naming RED's new VRF id leaves the L3VNI and the mark",
    "the echo then takes the L3VNI, a commit asks the IP-VRF's replay",
    "RED's instance made again is published by a commit from zebra's add",
    "the end of a published IP-VRF takes the L3VNI",
    "the end of an IP-VRF published before a connect takes the L3VNI",
    "the end of an IP-VRF published without zebra's add takes the L3VNI",
    "zebra's connect looks up as many instances for three IP-VRFs as for one",
    "the end of a full replay looks up as many instances for three IP-VRFs as for one",
    "the echo looks up as many instances for three IP-VRFs as for one",
    "RED's VRF id gone, the echo logs the L3VNI gone and drops its delete",
    "RED's VRF id gone, the echo takes the L3VNI",
    "RED's VRF id gone, a commit after the echo asks no replay",
    "RED's VRF id gone after an add naming the new one, the end of the replay finds the add",
    "RED's VRF id gone after an add naming the new one, the echo logs the L3VNI gone and drops its delete",
    "RED's VRF id gone after an add naming the new one, the echo takes the L3VNI",
    "RED linked to the new VRF id, a commit publishes the add the echo kept and asks no replay",
    "RED's VRF id gone, a commit of another L3VNI takes the old one",
    "RED's VRF id gone, a commit of another L3VNI logs no missing instance",
    "the first L3VNI declared again is not published and its replay asked",
    "a VRF away whose id leads to no instance takes the L3VNI",
    "a VRF away whose id leads to no instance logs no missing instance",
    "an add naming a VRF id that leads to no instance leaves RED the model's",
    "an add naming a VRF id that leads to no instance publishes nothing",
    "another L3VNI in the place of RED's: no route of the first one's route target stays",
    "another L3VNI in the place of RED's: no route of the first one's route target comes in",
    "RED's instance ended after that, a route of the first L3VNI's route target reads no instance",
    "a commit that removes the subnet's last bridge domain withdraws its route",
    "zebra's late delete of that subnet leaves no route",
    "a commit that replaces the L3VNI too withdraws the route",
    "zebra's add of the other L3VNI does not announce the subnet again",
    "zebra's late delete of the subnet after it leaves no route",
    "a commit that replaces the L3VNI alone announces the subnet under the other one",
    "a subnet two bridge domains have stays when a commit removes one",
    "the subnet of a bridge domain zebra has not added is announced",
    "another L3VNI's add announces it again, the bridge domain still not added",
    "it stays announced when zebra takes the bridge domain's VNI away",
    "a commit that removes the bridge domain zebra has not added withdraws it",
    "the subnet is not announced while its VRF is away",
    "the VRF back without the SVI, the subnet is not announced",
    "the SVI in the new VRF, the subnet is announced",
    "a domain of another name takes the L3VNI of the IP-VRF that was published",
    "a domain of another name asks the IP-VRF's replay",
    "zebra's delete and add after its own commit publish it",
]:
    TestBgpModelEvpnL3vni.okfail(check)
