.. _static:

******
STATIC
******

:abbr:`STATIC` is a daemon that handles the installation and deletion
of static routes.

.. _starting-static:

Starting STATIC
===============

.. program:: staticd

:abbr:`STATIC` supports all the common FRR daemon start options
(:ref:`common-invocation-options`).

.. include:: config-include.rst

.. _static-route-commands:

Static Routes
=============

Static routes are configured in the model-driven module ``frr-static``,
with the MD-CLI (:ref:`md-cli`): the routes of a VRF are the
``static-routes`` of the VRF's entry in the list of VRFs
(:ref:`vrf-model`), the default VRF's those of the entry ``default``. Each route lists its next
hops (gateways, interfaces, a blackhole), each next hop with its own
distance, metric, tag and weight. The next hops of a route with the same
distance and metric are one ECMP set, the others take over when it cannot
be used (floating static routes). The module's descriptions in
:file:`yang/frr-static.yang` give every leaf.

A route to 192.0.2.0/24 through 10.0.0.2 at distance 20 and a blackhole
for 198.51.100.0/24, as the tree of a commit::

   {
     "frr-vrf:vrf": [
       {
         "name": "default",
         "frr-static:static-routes": {
           "route": [
             {
               "prefix": "192.0.2.0/24",
               "gateway": [{"address": "10.0.0.2", "distance": 20}]
             },
             {"prefix": "198.51.100.0/24", "blackhole": {}}
           ]
         }
       }
     ]
   }

There are no ``ip route``, ``ipv6 route`` and ``ip mroute`` commands: a
configuration that still has them is converted with
:file:`tools/bgp-convert`, which turns them into ``frr-static``. A source
prefix of length 0 (``ipv6 route X from ::/0 ...``) becomes the plain route
of ``X``, as zebra ran it, and a BFD source of ``0.0.0.0`` or ``::`` is
written as no source.

Showing Static Route Status
===========================

.. clicmd:: show static routes [vrf NAME] [json]

   Display information about all configured static routes, including the
   internal state of each nexthop.  This is a diagnostic tool for understanding
   **why a static route is or is not installed** in the RIB.

   Unlike ``show ip route`` (which displays what zebra has in its RIB), this
   command shows staticd's own view: what it has been configured with, what
   it has sent to zebra, and the per-nexthop status that determines whether a
   nexthop is actually inserted.

   For every nexthop the output includes:

   ``active / inactive``
      Whether the nexthop would currently be included when the route is sent
      to zebra.  A nexthop can be *inactive* while the overall route shows as
      *installed* (zebra accepted the route because at least one **other**
      nexthop was active).

   ``nh-registered``
      Whether staticd has registered this nexthop for tracking with zebra.

   ``nh-valid``
      Whether zebra's nexthop tracking has confirmed that a route to this
      gateway exists.

   ``ifindex``
      For interface nexthops, the kernel interface index (0 means the
      interface is not yet resolved).

   ``inactive reason``
      When a nexthop is inactive, a human-readable reason is shown, for
      example:

      - *nexthop vrf is not active/known*
      - *nexthop is not reachable (no route to nexthop)*
      - *interface does not exist in specified vrf*
      - *interface is not active*
      - *BFD session is down*
      - *rejected by zebra (e.g. another route with lower distance exists)*
      - *table 100 is the table of VRF RED*

      The last one is for a route of a kernel table that the route names by
      its number. The table belongs to the kernel's VRF device that names it:
      when such a device comes, *staticd* takes its routes out of the table,
      and they are not routes of the VRF. They are back when the device goes.

   The optional ``json`` keyword produces machine-readable JSON output.

   Example (plain text)::

      node1# show static routes
      VRF default:
        IPv4 Unicast:
          10.0.0.0/8
            distance 1, tag 0
              nexthop dev test1
                active, ifindex: 9
              nexthop via 172.16.0.2
                inactive, nh-registered: yes, nh-valid: no
                inactive reason: nexthop is not reachable (no route to nexthop)

   Example (JSON)::

      node1# show static routes json
      {
        "default": {
          "routes": [
            {
              "prefix": "10.0.0.0\/8",
              "vrf": "default",
              "afi": "ipv4",
              "safi": "unicast",
              "paths": [
                {
                  "distance": 1,
                  "tag": 0,
                  "tableId": 0,
                  "nexthops": [
                    {
                      "type": "interface",
                      "active": true,
                      "routeState": "installed",
                      "nexthopVrf": "test1",
                      "interface": "test1",
                      "interfaceIndex": 9
                    },
                    {
                      "type": "ipv4-gateway",
                      "active": false,
                      "routeState": "installed",
                      "nexthopVrf": "default",
                      "gateway": "172.16.0.2",
                      "nhRegistered": true,
                      "nhValid": false,
                      "reasonInactive": "nexthop is not reachable (no route to nexthop)"
                    }
                  ]
                }
              ]
            }
          ]
        }
      }

   .. note::

      The ``routeState`` field reflects the route-level state reported by
      zebra (installed / not-installed).  Because zebra reports a single
      state for the whole route, it is possible for an individual nexthop to
      show ``routeState: installed`` while being ``active: false``.  This
      means zebra accepted the route using other active nexthop(s), but
      this particular nexthop was **not** included.  The ``active`` field
      and ``reasonInactive`` / ``inactive reason`` provide the per-nexthop
      truth.

SRv6 Static SIDs Commands
=========================

.. clicmd:: segment-routing
   :daemon: staticd

   Move from configure mode to segment-routing node.

.. clicmd:: srv6

   Move from segment-routing node to srv6 node.

.. clicmd:: static-sids

   Move from srv6 node to static-sids node. In this static-sids node, user can
   configure static SRv6 SIDs.

.. clicmd:: sid X:X::X:X/M locator NAME behavior <uN|uA|uDT4|uDT6|uDT46> [vrf VRF] [interface IFNAME [nexthop X:X::X:X]]

   Specify the locator sid manually. Configuring a local sid in a purely static mode
   by specifying the sid value would generate a unique SID.
   This feature will support the configuration of static SRv6 decapsulation on the system.

   It supports the following behaviors: uN, uA, uDT4, uDT6, uDT46.

   When configuring the local sid, if the action is set to 'uN', no vrf should be set.
   For uDT4, uDT6 and uDT46, it is necessary to specify a specific vrf.
   The uA behavior requires the outgoing interface and optionally the IPv6 address of the Layer 3 adjacency
   to which the packet should be forwarded.

::

   router# configure terminal
   router(config)# segment-routing
   router(config-sr)# srv6
   router(config-srv6)# static-sids
   router(config-srv6-sids)# sid fcbb:bbbb:1:fe01::/64 locator LOC1 behavior uDT6 vrf Vrf1
   router(config-srv6-sids)# sid fcbb:bbbb:1:fe02::/64 locator LOC1 behavior uDT4 vrf Vrf1
   router(config-srv6-sids)# sid fcbb:bbbb:1:fe03::/64 locator LOC1 behavior uDT46 vrf Vrf2
   router(config-srv6-sids)# sid fcbb:bbbb:1:fe04::/64 locator LOC1 behavior uA interface eth0 nexthop 2001::2

   router(config-srv6-locator)# show run
   ...
   segment-routing
    srv6
     static-sids
      sid    fcbb:bbbb:1:fe01::/64 locator LOC1 behavior uDT6 vrf Vrf1
      sid    fcbb:bbbb:1:fe02::/64 locator LOC1 behavior uDT4 vrf Vrf1
      sid    fcbb:bbbb:1:fe03::/64 locator LOC1 behavior uDT46 vrf Vrf2
      sid    fcbb:bbbb:1:fe04::/64 locator LOC1 behavior uA interface eth0 nexthop 2001::2
       !
   ...
