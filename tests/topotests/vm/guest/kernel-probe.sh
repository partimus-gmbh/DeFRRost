#!/bin/bash
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Boot check of a topotest VM kernel, run in the guest by build.sh.
# Creates one instance of every kernel feature the topotests need in a
# scratch network namespace and fails loudly on the first one that the
# kernel refuses.

set -u

fails=0
probe() {
	local what=$1
	shift
	if out=$("$@" 2>&1); then
		echo "probe ok: $what"
	else
		echo "PROBE FAILED: $what: $* -> $out"
		fails=$((fails + 1))
	fi
}

ns=probe
ip netns add $ns
n() { ip -n $ns "$@"; }

probe "netns" ip netns exec $ns true
probe "veth" n link add v0 type veth peer name v1
probe "dummy" n link add d0 type dummy
probe "bridge with VLAN filtering" n link add br0 type bridge vlan_filtering 1
probe "bridge vlan" n link set v0 master br0
probe "vlan 802.1q" n link add link d0 name d0.10 type vlan id 10
probe "vxlan" n link add vx0 type vxlan id 100 local 10.0.0.1 dstport 4789 nolearning
probe "vxlan external" n link add vx1 type vxlan external local 10.0.0.1 dstport 4790 nolearning
probe "vrf" n link add red type vrf table 10
probe "macvlan" n link add link br0 name mv0 type macvlan mode private
probe "bond" n link add bond0 type bond mode 802.3ad
probe "gre" n link add gre1 type gre local 10.0.0.1 remote 10.0.0.2
probe "link up" n link set d0 up
probe "address" n addr add 10.0.0.1/24 dev d0
probe "nexthop object" n nexthop add id 1 via 10.0.0.2 dev d0
probe "nexthop group" n nexthop add id 2 group 1
probe "route via nexthop object" n route add 192.0.2.0/24 nhid 2
probe "mpls module" ip netns exec $ns sysctl -q -w net.mpls.platform_labels=1000
probe "mpls input" ip netns exec $ns sysctl -q -w net.mpls.conf.d0.input=1
probe "mpls route" n -f mpls route add 100 via inet 10.0.0.2 dev d0
probe "mpls encap" n route add 198.51.100.0/24 encap mpls 200 via 10.0.0.2 dev d0
probe "seg6 encap" n -6 route add 2001:db8::/64 encap seg6 mode encap segs 2001:db8:1::1 dev d0
probe "tc clsact" ip netns exec $ns tc qdisc add dev d0 clsact
probe "tc flower" ip netns exec $ns tc filter add dev d0 ingress protocol ip flower ip_proto udp action drop
probe "tc basic" ip netns exec $ns tc filter add dev d0 egress basic action pass
probe "tc fw" ip netns exec $ns tc filter add dev d0 ingress protocol ip handle 1 fw action drop
probe "tc u32" ip netns exec $ns tc filter add dev d0 ingress protocol ip u32 match ip dst 192.0.2.1/32 action drop
probe "tc skbedit" ip netns exec $ns tc filter add dev d0 egress protocol ip u32 match u32 0 0 action skbedit priority 1
probe "tc bpf" ip netns exec $ns tc filter add dev d0 ingress bpf bytecode "1,6 0 0 0," action pass
probe "tc netem" ip netns exec $ns tc qdisc add dev v1 root netem delay 1ms
probe "ip rule" n rule add from 10.0.0.0/24 table 10
probe "bpf jit" grep -qx "[12]" /proc/sys/net/core/bpf_jit_enable
probe "btf" test -s /sys/kernel/btf/vmlinux
probe "pktgen" sh -c "modprobe pktgen && test -w /proc/net/pktgen/pgctrl"

ip netns del $ns
if [ $fails -ne 0 ]; then
	echo "kernel-probe: $fails probes failed on $(uname -r)"
	exit 1
fi
echo "kernel-probe: all probes passed on $(uname -r)"
