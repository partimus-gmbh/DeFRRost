*********
Filtering
*********

FRR provides many very flexible filtering features. Filtering is used
for both input and output of the routing information. Once filtering is
defined, it can be applied in any direction.

Access lists and prefix lists are configuration data of the YANG module
``frr-filter``: the lists ``access-list`` and ``prefix-list`` under
``frr-filter:lib``, keyed by ``type`` (``ipv4``, ``ipv6`` and, for access
lists, ``mac``) and ``name``. They are written as model data, in the YANG
section of a configuration file (behind ``yang-config json``, see
:ref:`md-cli-persistence`) or in the MD-CLI (see :ref:`md-cli`). No text
command configures them. The show, clear and debug commands below remain.

IP Access List
==============

Each access list holds a list ``entry`` keyed by ``sequence``. An entry has an
``action`` (``permit`` or ``deny``) and one value to match.

sequence
   The sequence number may be any number from 1 to 4294967295.

ipv4-prefix, ipv4-exact-match
   Basic filtering matches a prefix (``ipv4-prefix``, or ``ipv6-prefix`` in an
   IPv6 list), optionally with ``ipv4-exact-match`` (``ipv6-exact-match``).

host, network, source-any, destination-host, destination-network, destination-any
   The extended access-list style enables filtering on both source and
   destination IP addresses (or source and group, if used for multicast
   boundaries). The source is given by ``host``, ``network`` or
   ``source-any``, the destination by ``destination-host``,
   ``destination-network`` or ``destination-any`` (in an IPv6 list the same
   leaves with the prefix ``ipv6-``).

   If providing a mask, note that the access-lists use wildcard masks (inverse
   matching logic of subnet masks). If specifying a host, only the single
   address given will be matched.

any
   Matches anything.

.. note ::

   If an access-list is specified but no match is found, the default verdict
   is deny.

.. clicmd:: show <ip|ipv6> access-list [json]

   Display all IPv4 or IPv6 access lists.

   If the ``json`` option is specified, output is displayed in JSON format.

.. clicmd:: show <ip|ipv6> access-list WORD [json]

   Display the specified IPv4 or IPv6 access list.

   If the ``json`` option is specified, output is displayed in JSON format.


IP Prefix List
==============

Prefix lists provide the most powerful prefix based filtering mechanism. In
addition to access list functionality, a prefix list has prefix length range
specification and sequential number specification. You can add or delete
prefix based filters to arbitrary points of a prefix list using the sequence
number.

If no prefix list is specified, it acts as permit. If a prefix list is
defined, and no match is found, default deny is applied.

Each prefix list holds a list ``entry`` keyed by ``sequence``. An entry has an
``action`` (``permit`` or ``deny``) and either a prefix (``ipv4-prefix`` or
``ipv6-prefix``) or ``any``.

sequence
   The sequence number may be any number from 1 to 4294967295.

ipv4-prefix-length-lesser-or-equal
   Specifies prefix length. The prefix list will be applied if the prefix
   length is less than or equal to this prefix length
   (``ipv6-prefix-length-lesser-or-equal`` in an IPv6 list).

ipv4-prefix-length-greater-or-equal
   Specifies prefix length. The prefix list will be applied if the prefix
   length is greater than or equal to this prefix length
   (``ipv6-prefix-length-greater-or-equal`` in an IPv6 list).

The lesser-or-equal and greater-or-equal lengths can be used together.

Matching of IP Prefix is performed from the smaller sequential number to the
larger. The matching will stop once any rule has been applied.

If neither length is given, the prefix length must match exactly the length
specified in the prefix list.

remark
   Descriptions may be added to prefix lists with the list's ``remark`` leaf.


.. _showing-ip-prefix-list:

Showing ip prefix-list
----------------------

A prefix list of ``/policy`` has entries of both families. ``show ip prefix-list``
shows those of IPv4, ``show ipv6 prefix-list`` those of IPv6, with the same
options.

.. clicmd:: show ip prefix-list [NAME] [json]

   Display the entries of all prefix lists that have one of the family, or of
   the prefix list with the name: the prefix, the type with its lengths, and
   how many routes the entry took. Of several entries that take a route the one
   with the longest prefix counts it.

   .. code-block:: frr

      ZEBRA: ip prefix-list CUSTOMERS: 2 entries
         192.0.2.0/24 exact (hit count: 3)
         198.51.100.0/24 range min-length 25 max-length 28 (hit count: 0)

   If the ``json`` option is specified, output is displayed in JSON format. An
   entry has ``prefix``, ``type``, ``minimumPrefixLength``,
   ``maximumPrefixLength`` and ``hitCount``.

.. clicmd:: show ip prefix-list summary [NAME] [json]

   Display how many entries a prefix list has, and how many of them take more
   than one length.

.. clicmd:: show ip prefix-list detail [NAME] [json]

   Display the summary and the entries.

.. clicmd:: show ip prefix-list NAME A.B.C.D/M [longer|first-match]

   Display the entries that take the prefix. With ``first-match`` display the
   one of them that counts the route, with ``longer`` the entries whose prefix is
   the given one or lies in it.

.. clicmd:: debug prefix-list NAME match <A.B.C.D/M|X:X::X:X/M> [address-mode]

   Execute the prefix list matching code for the specified list and prefix.
   Shows which entry takes it, if any. It is not counted.  (``address-mode`` is
   used for PIM RP lookups and skips prefix length checks.)

   The return value from this command is success only if the prefix list takes
   the prefix, so the command can be used in scripting.

Clear counter of ip prefix-list
-------------------------------

.. clicmd:: clear ip prefix-list [NAME [A.B.C.D/M]]

   Clears the counters of all IP prefix lists. Clear IP Prefix List can be used
   with a specified NAME or NAME and prefix.
