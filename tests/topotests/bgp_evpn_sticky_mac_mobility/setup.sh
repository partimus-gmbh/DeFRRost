#!/bin/bash
# SPDX-License-Identifier: ISC
#
# setup.sh <vtep-ip>: L2-VNI 100 bridged to a local access port.
#
# A bridge domain belongs to a tenant, and a model bgpd publishes it only
# while its SVI is in the tenant's VRF; a VLAN-unaware bridge that is up is
# its own SVI. So br100 is in RED, the VRF of the tenant.

set -e

vtep=$1

ip addr add "$vtep/32" dev lo

ip link add RED type vrf table 10
ip link set RED up
ip link add br100 type bridge stp_state 0
ip link set br100 master RED
ip link set br100 up
ip link add vxlan100 type vxlan id 100 local "$vtep" dstport 4789 nolearning
ip link set vxlan100 master br100
ip link set vxlan100 up
ip link add acc100 type dummy
ip link set acc100 master br100
ip link set acc100 up
