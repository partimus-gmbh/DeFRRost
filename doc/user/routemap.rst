.. _route-map:

**********
Route Maps
**********

Route maps provide a means to both filter and/or apply actions to route, hence
allowing policy to be applied to routes.

For a route reflector to apply a ``route-map`` to reflected routes, the route
reflector must allow outbound policy.

Route maps are configuration data of the YANG module ``frr-route-map``, with
the match conditions and set actions of the daemons in the augmenting modules
``frr-bgp-route-map``, ``frr-zebra-route-map``, ``frr-ospf-route-map``,
``frr-ospf6-route-map`` and ``frr-pim-route-map``. They are written as model
data, in the YANG section of a configuration file (behind ``yang-config
json``, see :ref:`md-cli-persistence`) or in the MD-CLI (see :ref:`md-cli`).
No text command configures them. The show and clear commands below remain.

Route maps are an ordered list of route map entries. Each entry may specify up
to four distinct sets of clauses:

.. glossary::

   Matching Conditions
      A route-map entry may, optionally, specify one or more conditions which
      must be matched if the entry is to be considered further, as governed by
      the Match Policy. If a route-map entry does not explicitly specify any
      matching conditions, then it always matches.

   Set Actions
      A route-map entry may, optionally, specify one or more Set Actions to set
      or modify attributes of the route.

   Matching Policy
      This specifies the policy implied if the :term:`Matching Conditions` are
      met or not met, and which actions of the route-map are to be taken, if
      any. The two possibilities are:

      - :dfn:`permit`: If the entry matches, then carry out the
        :term:`Set Actions`. Then finish processing the route-map, permitting
        the route, unless an :term:`Exit Policy` action indicates otherwise.

      - :dfn:`deny`: If the entry matches, then finish processing the route-map and
        deny the route (return `deny`).

      The `Matching Policy` is the ``action`` leaf of the entry. See below.

   Call Action
      Call to another route-map, after any :term:`Set Actions` have been
      carried out.  If the route-map called returns `deny` then processing of
      the route-map finishes and the route is denied, regardless of the
      :term:`Matching Policy` or the :term:`Exit Policy`. If the called
      route-map returns `permit`, then :term:`Matching Policy` and :term:`Exit
      Policy` govern further behaviour, as normal.

   Exit Policy
      An entry may, optionally, specify an alternative :dfn:`Exit Policy` to
      take if the entry matched, rather than the normal policy of exiting the
      route-map and permitting the route. The two possibilities are:

      - :dfn:`next`: Continue on with processing of the route-map entries.

      - :dfn:`goto N`: Jump ahead to the first route-map entry whose order in
        the route-map is >= N. Jumping to a previous entry is not permitted.

The default action of a route-map, if no entries match, is to deny.  I.e. a
route-map essentially has as its last entry an empty *deny* entry, which
matches all routes. To change this behaviour, one must specify an empty
*permit* entry as the last entry in the route-map.

To summarise the above:

+--------+--------+----------+
|        | Match  | No Match |
+========+========+==========+
| Permit | action | cont     |
+--------+--------+----------+
| Deny   | deny   | cont     |
+--------+--------+----------+

action
   - Apply *set* statements
   - If *call* is present, call given route-map. If that returns a ``deny``,
     finish processing and return ``deny``.
   - If *Exit Policy* is *next*, goto next route-map entry
   - If *Exit Policy* is *goto*, goto first entry whose order in the
     list is >= the given order.
   - Finish processing the route-map and permit the route.

deny
   The route is denied by the route-map (return ``deny``).

cont
   goto next route-map entry

.. _route-map-show-command:

.. clicmd:: show route-map [WORD] [json]

   Display the policy statements of ``/policy`` as each daemon applies them.
   If WORD is supplied narrow choice to that particular policy statement.

   .. code-block:: frr

      ZEBRA:
      route-map: FROM-PEERS Invoked: 12 Uses: 1
       accept, sequence 1, entry customers Invoked 12
        From:
          prefix-list CUSTOMERS
        Action:
          tag 100
       default-action reject Invoked 7
        Action:

   An entry has its type (``accept``, ``reject``, ``next-entry`` or
   ``next-policy``), its position from 1, its name, and what stands below
   ``from`` and ``action``. The default action is shown where one is set.
   ``Uses`` counts the places that name the policy, and the policies that call
   it.

   ``Invoked`` of an entry counts the routes that the entry was asked about,
   whether it matched them or not. An entry is not asked about a route that an
   entry before it decided. In a policy with several entries that have a prefix
   list, those whose list does not take the route are not asked either. The
   count goes with the name of the entry: it stays when the entry moves or gets
   another content, and an entry with a new name begins at 0.

   An entry that this daemon cannot apply never matches in it. ``Inactive here``
   names the reasons. A default action that it cannot apply counts as not set.

   If the ``json`` option is specified, output is displayed in JSON format:
   for each policy ``invoked``, ``useCount``, ``rules`` and, where one is set,
   ``defaultAction``. A rule has ``sequenceNumber`` (its position), ``name``,
   ``type``, ``invoked``, ``matchClauses``, ``setClauses`` and, where there are
   some, ``inactiveClauses``.

.. clicmd:: show route-map-unused [json]

   Display the policy statements that no place of a daemon names and no other
   policy calls, in the form of ``show route-map``.

   If the ``json`` option is specified, output is displayed in JSON format.

.. _route-map-clear-counter-command:

.. clicmd:: clear route-map counters [WORD]

   Clear the counters of the policy statements and of their entries, so that
   subsequent show commands count since the last clear. If WORD is specified
   clear just the counters of that policy statement.


.. _route-map-command:

Route Map Entries
=================

A route map is an instance of the list ``route-map`` under
``frr-route-map:lib``, keyed by its ``name``. Its entries are the list
``entry``, keyed by ``sequence`` (the order of the entry, 1 to 65535). The
``action`` leaf of an entry is its ``Match Policy``: *permit* or *deny*.

An entry holds its match conditions in the list ``match-condition``, keyed by
``condition``, and its set actions in the list ``set-action``, keyed by
``action``. Both keys are YANG identities. The identities of ``frr-route-map``
are listed below by their bare name, those of an augmenting module with its
module name as prefix (for example ``frr-bgp-route-map:peer``).

.. _route-map-match-command:

Match Conditions
================

The conditions on the prefix of a route (its address list, prefix list and
prefix length) are of one address family: one of IPv4 does not match a route
with an IPv6 prefix, and the reverse. The prefix of an EVPN type-2 or type-5
route and of a FlowSpec route is the IP prefix in it. A list that does not
exist and a prefix list without an entry match nothing.

``ipv4-address-list``
   Matches the specified access list.

``ipv4-prefix-list``
   Matches the specified prefix list.

``frr-zebra-route-map:ipv4-prefix-length``
   Matches the specified prefix length (0-32). This is a Zebra specific match
   condition.

``ipv6-address-list``
   Matches the specified access list.

``ipv6-prefix-list``
   Matches the specified prefix list.

``frr-zebra-route-map:ipv6-prefix-length``
   Matches the specified prefix length (0-128). This is a Zebra specific match
   condition.

``ipv4-next-hop-list``
   Match the next-hop according to the given access-list.

``frr-bgp-route-map:ipv4-nexthop``
   This is a BGP specific match condition. Matches the specified IPv4
   address.

``ipv4-next-hop-prefix-list``
   Match the next-hop according to the given prefix-list.

``ipv6-next-hop-list``
   Match the next-hop according to the given access-list.

``frr-bgp-route-map:ipv6-nexthop``
   This is a BGP specific match condition. Matches the specified IPv6
   address.

``ipv6-next-hop-prefix-list``
   Match the next-hop according to the given prefix-list.

``frr-bgp-route-map:as-path-list``
   Matches the specified AS path list.

``match-metric``
   Matches the specified metric.

``match-tag``
   Matches the specified tag value associated with the route.

``frr-bgp-route-map:match-vpn-dataplane``
   Accept VPN paths with the appropriate dataplane (``mpls``, ``srv6`` or
   ``vxlan``).

``frr-bgp-route-map:match-local-preference``
   Matches the specified local preference.

``frr-bgp-route-map:match-community``
   Matches the specified community list (leaf ``comm-list-name``).
   ``comm-list-name-exact-match`` specifies to do the exact matching of the
   communities, while ``comm-list-name-any`` can match any community specified
   in the community list.

``frr-bgp-route-map:src-peer``
   This is a BGP specific match condition. Matches the source peer if the
   neighbor was specified in this manner (``src-peer-ipv4-address``,
   ``src-peer-ipv6-address`` or ``src-peer-interface``). Useful to announce
   the routes that was originated by the source peer.

``frr-bgp-route-map:peer``
   This is a BGP specific match condition.

   - ``peer-ipv4-address``: matches the peer ip address if the neighbor was
     specified in this manner.
   - ``peer-ipv6-address``: matches the peer ipv6 address if the neighbor was
     specified in this manner.
   - ``peer-interface``: matches the peer interface name specified if the
     neighbor was specified in this manner, or the peer group name specified
     for the peer in question.

``frr-zebra-route-map:source-protocol``, ``frr-bgp-route-map:source-protocol``
   This is a ZEBRA and BGP specific match condition. Matches the originating
   protocol specified.

``frr-zebra-route-map:source-instance``
   This is a ZEBRA specific match condition. The number is a range from
   (0-255). Matches the originating protocols instance specified.

``frr-bgp-route-map:evpn-route-type``
   This is a BGP EVPN specific match condition. It matches to EVPN route-type
   from type-1 (EAD route-type) to type-5 (Prefix route-type), given by its
   name (ead, macip, multicast, es, prefix).

``frr-bgp-route-map:evpn-vni``
   This is a BGP EVPN specific match condition which matches to EVPN VNI id.
   The number is a range from (1-16777215). It only matches VXLAN routes of
   type-1 (EAD), type-2 (MAC/IP Advertisement) and type-5 (IP Prefix), and
   matches if any of their MPLS Label fields carries the VNI, so on type-2
   routes both the L2VNI (MPLS Label1) and the L3VNI (MPLS Label2). It does
   not match a route outside of EVPN. Other EVPN routes are ignored by this
   match rather than not matched: a route-map entry whose matches all ignore
   a route is skipped, and if every entry skips it, the route is permitted.
   The conditions below match a single label field.

``frr-bgp-route-map:evpn-l2vni``
   Matches the L2VNI, the MPLS Label1 field of a type-2 route. Only VXLAN
   routes match.

``frr-bgp-route-map:evpn-l3vni``
   Matches the L3VNI, the MPLS Label2 field of a type-2 route or the MPLS
   Label field of a type-5 route. Only VXLAN routes match. A type-2 route
   without MPLS Label2 does not match.

``frr-bgp-route-map:evpn-rt2-mpls-label1``, ``frr-bgp-route-map:evpn-rt2-mpls-label2``, ``frr-bgp-route-map:evpn-rt5-mpls-label``
   Match the MPLS Label1 or MPLS Label2 field of a type-2 route, or the MPLS
   Label field of a type-5 route. These match routes of every
   encapsulation. The value is a VNI on VXLAN routes (:rfc:`8365`, all 24
   bits of the field) and an MPLS label on all other routes (the high-order
   20 bits of the field).

   For all five label conditions, a route that does not have the field, of
   another route type, or of another encapsulation where only VXLAN is
   matched, does not match. The number is a range from (0-16777215).

.. _route-map-set-command:

Set Actions
===========

The set actions of an entry run in one order. The order in which they were
configured or edited does not matter:

1. The actions that clear an attribute or take values out of it:
   ``as-path-exclude``, ``comm-list-delete``, ``large-comm-list-delete``,
   ``extended-comm-list-delete`` and ``set-extcommunity-none``.
2. The bounds of the metric: ``set-max-metric`` and ``set-min-metric``.
3. The actions that replace an attribute, which are all those not named in 1,
   2 and 4.
4. The actions that add to an attribute: ``as-path-prepend``,
   ``comm-list-add`` and the other ``set-extcommunity-`` actions.

Within each of the four groups the actions run in the order of their names,
without the module name. For the actions that work on the same attribute this
means:

- ``set-community`` runs after ``comm-list-replace``. With ``additive`` it adds
  to the communities of the list, with any other value, or with no community,
  its own value is the result.
- ``aigp-metric`` runs before ``set-metric``. A metric taken from the AIGP
  attribute is the one the entry sets, and an AIGP metric taken from the IGP
  metric does not see the metric the entry sets.
- ``ipv6-peer-address`` runs after ``ipv6-nexthop-global``, and the VPN next
  hops (``ipv4-vpn-address``, ``ipv6-vpn-address``) after the next hops of the
  same address family. ``set-ipv4-nexthop`` has the place of
  ``ipv4-next-hop``: an entry takes one of the two.
- ``set-metric`` runs after ``set-max-metric`` and ``set-min-metric`` and keeps
  to them. A bound of an earlier entry holds as well, unless the entry sets
  that bound itself.
- ``set-min-metric`` runs after ``set-max-metric``: the minimum wins when it is
  above the maximum. Of two bounds from different entries the later one wins.

For example an entry with ``comm-list-delete``, ``set-community`` and
``comm-list-add`` results in the communities of ``set-community`` and those of
the added list, also when the deleted list matches some of them.

.. program:: configure

``set-tag``
   Set a tag on the matched route.

   Additionally if you have compiled with the :option:`--enable-realms`
   configure option. Tag values from (1-255) are sent to the Linux kernel as a
   realm value. Then route policy can be applied. See the tc man page.  As
   a note realms cannot currently be used with the installation of nexthops
   as nexthop groups in the linux kernel.

``ipv4-next-hop``
   Set the BGP nexthop address to the specified IPv4 address.  For both
   incoming and outgoing route-maps.  In a route-map of a VRF's VPN import or
   export the address is told to neighbors alone, see
   :ref:`bgp-vrf-leak-next-hop`.

``frr-bgp-route-map:set-ipv4-nexthop``
   With the value ``peer-address``: set the BGP nexthop address to the
   address of the peer.  For an incoming route-map this means the ip address
   of our peer is used.  For an outgoing route-map this means the ip address
   of our self is used to establish the peering with our neighbor.

   With the value ``unchanged``: pass the route through without changing its
   nexthop.

``frr-bgp-route-map:ipv6-peer-address``
   Set the BGP nexthop address to the address of the peer.  For an incoming
   route-map this means the ipv6 address of our peer is used.  For an outgoing
   route-map this means the ip address of our self is used to establish the
   peering with our neighbor.

``frr-bgp-route-map:ipv6-prefer-global``
   For Incoming and Import Route-maps if we receive a v6 global and v6 LL
   address for the route, then prefer to use the global address as the nexthop.

``frr-bgp-route-map:ipv6-nexthop-global``
   Set the next-hop to the specified IPv6 address for both incoming and
   outgoing route-maps.  In a route-map of a VRF's VPN import or export the
   address is told to neighbors alone, see :ref:`bgp-vrf-leak-next-hop`.

``frr-bgp-route-map:set-local-preference``
   Set the BGP local preference. A value prefixed with ``+`` is added to the
   existing local preference, a value prefixed with ``-`` is subtracted from
   it.

``frr-bgp-route-map:distance``
   Set the Administrative distance to use for the route.
   This is only locally significant and will not be dispersed to peers.

``frr-bgp-route-map:weight``
   Set the route's weight.

``set-metric``
   Set the route metric. When used with BGP, set the BGP attribute MED to a
   specific value (``value``). Use ``add-metric``/``subtract-metric`` to add
   or subtract the specified value to/from the existing MED. Use
   ``use-round-trip-time`` to set the MED to the round trip time or
   ``add-round-trip-time``/``subtract-round-trip-time`` to add/subtract the
   round trip time to/from the MED.

   If ``use-igp`` is specified, then the actual value from the IGP protocol is
   used.

   If ``use-aigp`` is specified, then the actual value from the AIGP metric is
   used (encoded as MED instead of AIGP attribute).

``set-min-metric``
   Set the minimum metric for the route.

``set-max-metric``
   Set the maximum metric for the route.

``frr-bgp-route-map:aigp-metric``
   Set the BGP attribute AIGP to a specific value. If ``igp-metric`` is
   specified, then the value is the IGP metric to the next hop of the route,
   otherwise an arbitrary value. A route without a next hop to ask for has its
   MED taken: one that this router redistributes, and every route in the policy
   that receives it, which runs before the next hop is known. A value of 0 is valid: the route carries the AIGP attribute
   with a metric of 0, which is compared in the best path selection.

   If the value is prefixed with ``+``, it is added to the AIGP metric of the
   route, and the result is capped at 0xffffffffffffffff. A route without the
   AIGP attribute is left unchanged. RFC 7311 requires the AIGP metric to be
   increased by a non-zero amount when the nexthop is changed, even on a direct
   link where no IGP is running: for instance, an AIGP metric of ``+10`` in the
   outbound route-map of an eBGP neighbor provides this increase.

``frr-bgp-route-map:as-path-prepend``
   Set the BGP AS path to prepend.

``frr-bgp-route-map:as-path-exclude``
   Drop the given AS numbers from the BGP AS path.

``frr-bgp-route-map:set-community``
   Set the BGP community attribute.

``frr-bgp-route-map:extended-comm-list-delete``
   Remove extended communities from a route that match the specified
   extcommunity-list. Both standard and expanded lists may be used. See
   :ref:`bgp-extended-community-lists` in the BGP documentation.

``ipv6-next-hop``
   Set the BGP-4+ link local IPv6 nexthop address.

``frr-bgp-route-map:set-origin``
   Set BGP route origin (``egp``, ``igp`` or ``incomplete``).

``frr-bgp-route-map:table``
   Set the BGP table to a given table identifier

``set-sr-te-color``
   Set the color of a SR-TE Policy to be applied to a learned route. The SR-TE
   Policy is uniquely determined by the color and the BGP nexthop.

``frr-bgp-route-map:set-l3vpn-nexthop-encapsulation``
   Accept L3VPN traffic over GRE encapsulation.

.. _route-map-call-command:

Call Action
===========

The ``call`` leaf of an entry names a route-map to call. If it returns deny,
deny the route and finish processing the route-map.

A called route-map can call another one. A chain of more than 10 calls is
refused by the commit, so is a route-map that calls itself, directly or
through others.

.. _route-map-exit-action-command:

Exit Policy
===========

The ``exit-policy`` leaf of an entry selects the :term:`Exit Policy`:

``next``
   Proceed on to the next entry in the route-map.

``goto``
   Proceed processing the route-map at the first entry whose order is >= the
   sequence given in the ``goto-value`` leaf.

.. _route-map-optimization-command:

Route Map Optimization
======================

The ``optimization-disabled`` leaf of a route map controls the route-map
processing optimization. The optimization is enabled by default. It changes
the time a route map takes and nothing else: the result, the entries that
apply and their order are the same without it.
A prefix-tree is made of the prefixes in the prefix-lists that the entries of
the route map name. An entry whose list has no prefix that covers the prefix
of the route cannot match it and is not asked. All other entries are asked in
the order of their sequences.
