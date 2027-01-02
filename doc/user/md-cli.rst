.. _md-cli:

*****************************
The MD-CLI and the legacy CLI
*****************************

vtysh has two command line engines.

The **legacy CLI** is the CLI FRR always had: every configuration command
takes effect at once. It configures every top-level node of the YANG
schema that is not model-driven.

The **MD-CLI** (model-driven CLI) edits a candidate configuration and applies
it with a commit. Its commands come from the YANG schema of the model-driven
top-level nodes, so every node below such a node can be configured and
read, and nothing else. Its workflow follows the model-driven CLI of Nokia SR OS:
configuration modes, a context that moves through the tree, ``compare``,
``validate``, ``commit`` and ``info``.

Every top-level node of the YANG schema has one owner. The ``model-driven``
extension of :file:`frr-cli.yang` marks a module, whose top-level nodes then
all belong to the MD-CLI, or one top-level node, which belongs to the MD-CLI
while the module's other top-level nodes stay with the legacy CLI: the list
``vrf`` of ``frr-vrf`` is model-driven (:ref:`vrf-model`), its ``lib`` is not.
Every other top-level node belongs to the legacy CLI. A node that a module
augments into the tree of another node belongs to the owner of that tree.
Today the model-driven configuration is the list ``vrf`` of ``frr-vrf``, the
modules ``frr-services``, ``frr-cli``, the BGP modules ``frr-bgp``, ``frr-bgp-policy``, ``frr-bgp-bmp``
and ``frr-bgp-rpki``, zebra's router wide settings ``frr-router``, this
router's name, domain and logging ``frr-system``, the key chains
``frr-key-chain``, the static routes ``frr-static`` (and
``frr-test-config``, a module for tests). A bgpd
that takes ``frr-bgp`` and ``frr-bgp-policy`` from mgmtd runs in model mode,
see :ref:`bgp-model-mode` for its life cycle and its repair.

.. _md-cli-engines:

Switching between the engines
=============================

An interactive vtysh session starts in the engine that ``cli-engine`` names
first (see :ref:`md-cli-cli-engine`), in the legacy CLI when it is not set.

.. clicmd:: /!md-cli

   Switch to the MD-CLI. vtysh prints ``Now in the MD-CLI``.

.. clicmd:: /!legacy-cli

   Switch to the legacy CLI. vtysh prints ``Now in the legacy CLI``.

.. clicmd:: //

   Switch to the other engine. The place in each engine (the legacy
   configuration node, the MD-CLI context) is kept across a switch.

.. clicmd:: //COMMAND

   Run one command in the other engine and stay where you are. From a legacy
   configuration node, ``//info /configure services`` shows the model-driven
   configuration without leaving the node.

``vtysh -c`` and piped input start in the legacy CLI and may use both
engines, so a script can switch with ``/!md-cli`` as its first line. In
``vtysh -c`` a line the MD-CLI refuses ends the run with a failure, so a
``commit`` further down does not commit the lines before it alone. The
configuration file loaders (``vtysh -b``, ``vtysh -f``) read legacy text and
a YANG section (:ref:`md-cli-persistence`): a file cannot switch engines,
``/!md-cli`` in it is an unknown command.

.. _md-cli-cli-engine:

Choosing the engines of a session
---------------------------------

``/configure cli cli-engine`` is an ordered list of ``legacy-cli`` and
``md-cli``. The first entry is the engine an interactive session starts in.
A session may switch only to an engine in the list, a switch to another one
is refused. Without a value both engines are allowed and a session starts in
the legacy CLI. A change applies to the sessions that start after its
commit. ``vtysh -c``, piped input and file loads are not affected.

::

   [/]
   admin@r1# edit-config exclusive
   (ex)[/]
   admin@r1# /configure cli cli-engine [md-cli legacy-cli]
   *(ex)[/]
   admin@r1# commit

.. _md-cli-modes:

Configuration modes
===================

A session of the MD-CLI starts in operational mode at the root. It reads the
configuration (``info``) and the state (``/state``), and changes nothing. A
configuration mode is entered with one of two workflows.

.. clicmd:: edit-config <exclusive|global|read-only>

   The explicit workflow. The session moves freely through ``/configure``,
   ``/state`` and ``/show`` and leaves the mode with ``quit-config`` at the
   root.

.. clicmd:: configure <exclusive|global|read-only>

   The implicit workflow. The session stays below ``/configure``: a command
   that would move it elsewhere is refused, a command with an absolute path
   (``/state ...``, ``/show ...``) runs. ``exit`` at ``/configure`` and
   ``exit all`` leave the mode.

The modes:

exclusive
   The session holds the MD-CLI's lock of the candidate from entry to exit.
   The model-driven part of the candidate starts as running. No other
   session may be exclusive or global at the same time. Changes not
   committed are dropped when the session leaves the mode.

global
   The session edits the shared candidate without a lock. Several global
   sessions may edit together. A validate or a commit takes the locks for
   its length. While another session's commit or a file load holds the
   candidate, a change is refused: try it again when that is done.

read-only
   The session reads the candidate and changes nothing.

``private`` is refused: mgmtd keeps one candidate, not one per session.
Confirmed commits and configuration groups are not supported.

The prompt shows the mode, the workflow and the context. ``(ex)[/configure
services]`` is the explicit workflow in exclusive mode, ``[ex:/configure
services]`` the implicit one. A leading ``*`` means the candidate holds
changes not committed yet.

Navigation and editing
======================

A line that names a path moves the context there, a line that ends in a
value sets that leaf. Paths start at the context, or at the root when they
start with ``/``. List entries take their keys after the list name, quoted
when needed::

   /configure vrf "T10" linux-vrf t10
   /configure services vpls "bd100" domain "dc" evpn vni 100

``?`` lists the words that may follow, with the description of each YANG
node, and the tab key completes a word, list keys of the candidate
included.

A leaf-list takes ``[a b]`` to replace all of its values in that order, a
single value adds one.

No path can name a value with both ``'`` and ``"``: a commit that brings one
into a leaf-list is refused, from a file and from another client too. A list key
cannot hold either of them.

.. _md-cli-words:

Communities, route targets and route distinguishers
---------------------------------------------------

The configuration holds these values in their parts, the MD-CLI takes and
shows each as one word:

.. list-table::
   :header-rows: 1

   * - Value
     - Line
   * - Community
     - ``/configure policy community-list "C" community 64500:100``
   * - Large community
     - ``/configure policy large-community-list "L" large-community 64500:1:2``
   * - Route target
     - ``/configure services vpls "bd100" domain "dc" evpn route-target export 64500:100``
   * - Route target to import, of any AS or address
     - ``/configure services vpls "bd100" domain "dc" evpn route-target import *:100``
   * - Route origin (site of origin)
     - ``/configure policy extended-community-list "E" route-origin 192.0.2.1:5``
   * - Route distinguisher
     - ``/configure services vpls "bd100" domain "dc" evpn rd 192.0.2.1:7``
   * - Domain id of D-PATH
     - ``/configure vrf "T" l3vpn domain "dc" domain-path-id 65000:101``

Route targets, route origins and route distinguishers have a type, which is
sent with them. The word gives it: an AS number up to 65535 is ``as2`` (two
octets, and a number up to 4294967295), a higher one ``as4`` (four octets,
and a number up to 65535), an address is ``ipv4`` (and a number up to 65535).
A small AS number in four octets is another value, it is typed and shown with
the name of its type: ``rd as4 64500:100``. A word that fits no type is
refused, as ``70000:70000``.

A word is written as it is shown, without leading zeros. AS numbers are
decimal, here and in leafs of their own. A community with a registered name is
``well-known no-export``, not ``community no-export``.

The parts can be typed one behind the other as well: ``community 64500 100``,
``route-target export as2 64500 100``, and for a route distinguisher
``rd as2 administrator 64500`` and ``rd as2 assigned-number 100``. The MD-CLI
shows the word for them. JSON, XML, the xpath of ``edit`` and the
configuration files have the parts.

``?`` shows the form of a word, ``<0-65535>:<0-65535>`` for a community, and
the words that the candidate has there. The tab key completes one of these.

.. clicmd:: pwd

   Print the context.

.. clicmd:: back

   Go up one level.

.. clicmd:: top

   Go to the top of the region (``/configure``, ``/state``).

.. clicmd:: exit [all]

   Go up one level, or to the root with ``all``. ``exit`` at the operational
   root leaves vtysh.

.. clicmd:: delete PATH [VALUE]

   Delete a leaf, a container, a list entry, one value of a leaf-list, or
   with no value all of a leaf-list.

.. clicmd:: insert PATH <first|last|before ENTRY|after ENTRY>

   Move an entry of a list whose order counts, or a value of such a
   leaf-list, to another place in it. PATH names the entry, ENTRY the one it
   goes before or after, by all of its key values or by the value. Both must
   be there: a new entry is made by its path, which puts it at the end, and
   then moved. Inside an entry ``insert first`` moves that entry. A list
   that is not ordered by the user is refused, and so is a value that only
   the schema gives. What counts is the new order: ``compare`` shows the
   fewest steps to it, which can name another entry than the one inserted.

.. clicmd:: edit <create|delete|merge|replace|remove> XPATH [json|xml] [DATA]

   Apply a YANG data tree at an xpath, as a NETCONF or RESTCONF edit does.
   The xpath must name a node of a model-driven top-level node. The rest of the line
   is the data, JSON unless ``xml`` is given. An attribute of the data is
   refused by name: ``insert`` of :rfc:`7950`, which says where an entry
   goes, is the operation ``edit move`` here. An edit needs data with at
   least one node, ``{"module:name":{}}`` empties a container.

.. clicmd:: edit move XPATH <first|last|before XPATH|after XPATH>

   Move an entry of a list whose order counts, or a value of such a
   leaf-list, as ``insert`` does and by the same rules. Each xpath names one
   entry with all of its keys, or one value (``label[.='200']``).

.. clicmd:: load <merge|replace> FILE

   Merge or replace the model-driven configuration of the candidate with a
   JSON file. mgmtd reads the file, so the path is one mgmtd can read. An
   empty file is no configuration.

.. clicmd:: rollback SLOT

   Put the model-driven part of a record of mgmtd's commit history into the
   candidate. ``show mgmt commit-history`` lists the slots, 0 is the newest.
   The legacy configuration is not touched, a commit applies the result.

``edit``, ``load`` and ``rollback`` work in the exclusive and global modes,
change only the model-driven top-level nodes of the candidate, and are
refused whole when a change would reach a top-level node of the legacy CLI.

Setting a node of one case of a choice removes the nodes of its other cases from the
candidate. Behind ``metric set 5`` in an entry of a policy ``metric add 7`` leaves the
``add`` alone.

Compare, validate, commit
=========================

.. clicmd:: compare [flat|full-context|summary]

   Show the difference between running and the candidate below the context,
   ``+`` for what the candidate adds, ``-`` for what it removes, ``~`` for an
   entry of an ordered list that moved, with the entry now before it. The
   entries a moved one passed do not show. These are the fewest moves from
   running's order to the candidate's, not the commands that were typed: of
   two entries that changed places the one that is first now is named, after
   ``insert A after B`` as after ``insert B before A``. A new entry of an ordered list
   that is not at the end has a line with the entry before it.
   ``flat``
   gives each line its path from the context, ``full-context`` its absolute
   path, ``summary`` the counts only. The counts take each list entry, each
   presence container and each leaf and leaf-list value that the
   difference adds, removes, changes or moves once: a new list entry with three
   leaves is four additions, a new domain with ``transport vxlan`` two (the
   entry and ``vxlan``). A container without presence does not count.

.. clicmd:: validate

   Validate the candidate.

.. clicmd:: commit

   Apply the model-driven part of the candidate. A commit that mgmtd or a
   daemon refuses prints the reason and leaves the candidate as it was, so
   it can be corrected and committed again. ``commit`` takes no arguments,
   there is no confirmed commit.

.. clicmd:: discard [PATH]

   Drop the changes not committed, below PATH only when one is given. A
   named member of an ordered list keeps its place, a whole ordered list
   gets running's order back.

.. clicmd:: quit-config

   Leave the explicit workflow, at the root.

Reading the configuration and the state
=======================================

.. clicmd:: info [running|intended|candidate] [flat|full-context|json|xml] [detail] [PATH]

   Show the configuration below the context or PATH: as a tree, flat with
   the path of each line, with full context, as JSON or as XML. ``detail``
   adds the values that are defaults. In a configuration mode ``info`` shows
   the candidate, in operational mode running. ``running`` and ``intended``
   (the same, there are no configuration groups) and ``candidate`` choose the
   datastore.

   A setting whose default depends on the :ref:`profile <profile>` shows
   with ``detail`` too, when it is not set: with the value of the profile
   of the datastore shown, like a YANG default. The candidate shows the
   values of the profile it holds, running those of the profile running
   holds, so a profile changed in the candidate shows in the candidate at
   once and in running after the commit. A setting that is set shows its
   value, also when it equals the profile's. Without ``detail``, in
   ``compare`` and in the saved configuration an unset setting does not
   appear.

``/state`` holds the operational state of the model-driven top-level nodes, read
with ``info`` like the configuration.

``show`` and ``/show`` run the show commands of the legacy CLI. A whole
command runs, the start of one becomes a context (``/show ip``) in which the
rest of the command is typed.

Commits of the two engines
==========================

Each engine has its own lock of the candidate and of running. A commit
commits only the top-level nodes of its own engine: a legacy command never takes
along edits that an MD-CLI session has not committed, and an exclusive
MD-CLI session never blocks the legacy CLI.

A commit that starts while the other engine's commit is still in progress is
refused with ``Another commit is in progress, try again`` or with the locked
datastore named, not queued.

.. _legacy-cli-rules:

Rules of the legacy CLI
=======================

- Every configuration command takes effect at once. There is no candidate,
  no commit and no rollback in the legacy CLI.

- A command whose change reaches a model-driven top-level node is refused before it
  changes anything, in every daemon and in every input (a terminal,
  ``vtysh -c``, ``vtysh -f``, the startup file, a daemon's own file)::

     % frr-services:services is model-driven, the MD-CLI configures it

  The other commands of the same input apply.

- The lines of a file that mgmtd takes (``vtysh -f``, ``vtysh -b``,
  ``frr-reload.py``) are applied in one commit at the end of the file. When
  it is refused, none of them applies and none of them stays behind for a
  later command to apply.

- The staging commands of mgmtd (``mgmt set-config``, ``mgmt
  delete-config``, ``mgmt edit``, ``mgmt load-config``, ``mgmt commit``,
  ``mgmt rollback``) are gone. Their counterparts are the MD-CLI's ``edit``,
  ``load``, ``commit``, ``discard`` and ``rollback``.

- The per-daemon transactional CLI (``--tcli``, with ``commit``,
  ``configure exclusive``, ``configure private``, ``rollback
  configuration``) and its sqlite rollback log (``--enable-config-rollbacks``)
  are gone.

.. _vrf-model:

The list of VRFs
================

The list ``vrf`` of ``frr-vrf`` (``/configure vrf NAME``, ``/frr-vrf:vrf``
in a path or a JSON tree) holds one entry per VRF of this node, with what
runs in it: the BGP instance (``bgp``), the static routes
(``static-routes``), zebra's settings (``router``), the BFD sessions
(``bfd``) and, for a tenant, its EVPN attachment (the ``l3vpn`` block with
its ``domain`` list). The entry ``default`` is the default VRF. An entry
that holds nothing is kept and written.

Two things are called VRF here:

- the entry of the list, named by its key ``name`` (up to 64 characters).
  Every other node that names a VRF of the model names an entry: a bridge
  domain's ``vrf``, a domain's ``underlay-vrf``, a static next hop's
  ``vrf``, BGP's ``import-from-instance`` and BMP's ``monitor-instance``.
- the Linux VRF, the VRF device of the kernel, whose name is at most 15
  characters. An entry runs in the Linux VRF its ``linux-vrf`` names, else
  in the one of its own name. A name longer than 15 characters needs
  ``linux-vrf``. ``default`` takes no ``linux-vrf``, and no ``linux-vrf`` is
  ``default``. Two entries with one Linux VRF are refused, and a BGP view
  takes neither the name of an entry nor its Linux VRF.

::

   /configure vrf "red"
   /configure vrf "tenant-blue-production" linux-vrf blue

.. _vrf-model-type:

The type of a VRF
-----------------

``type`` says what a VRF may be used for: ``plain`` (the default),
``underlay``, ``tenant`` or ``shared``. It only gates validation: a commit
whose configuration its type does not allow is refused, naming the first
node that needs another type, and a change of the type alone changes
nothing that runs.

``underlay`` (or ``shared``) is needed for

- the families ``l2vpn-evpn``, ``ipv4-vpn`` and ``ipv6-vpn`` of the VRF's
  BGP (the instance, a neighbor, an interface neighbor, a group or the
  ``neighbor-defaults``), and a session's ``domain``,
- being a domain's ``underlay-vrf``.

``tenant`` (or ``shared``) is needed for

- leaking with the VPN table in a unicast family's ``vpn-leaking``: a switch
  ``export-to-vpn`` or ``import-from-vpn``, the import or export route
  targets, the export RD, label, label allocation or next hop,
- the ``l3vpn`` block: its ``domain`` list (``l3vni``, RD, route targets,
  IP prefix routes) and the tenant wide ``evpn``,
- being a bridge domain's ``vrf``.

``plain`` allows none of these. ``shared`` allows all of them, for example
the default VRF that carries the fabric's sessions and has an L3VNI of its
own. The type adds no permission beyond these: the VPN, flowspec, labeled
unicast, link-state and unreachability families stay in ``vrf default``
only and EVPN in the underlay's instance only, whatever the types. Unicast
and multicast families, ``import-from-instance``, BMP and RPKI need no
type.

A bridge domain names its tenant in ``vrf`` (a fixed value of the bridge
domain): a change of a bridge domain's ``vrf`` retires the bridge domain
and makes it again in the new tenant, as a delete and an add would.

``info /configure vrf`` shows every entry, ``info /configure vrf "red"``
one. In JSON the list is ``"frr-vrf:vrf"``.

.. _md-cli-persistence:

The model-driven configuration in the configuration file
========================================================

``write memory`` saves the model-driven configuration after the text of the
legacy configuration, behind the line ``yang-config json``, as JSON to the end
of the file. The section is written only when there is model-driven
configuration.

::

   ...
   service integrated-vtysh-config
   !
   yang-config json
   {
     "frr-vrf:vrf": [
       {
         "name": "default",
         "frr-bgp:bgp": {
           "autonomous-system": 65000,
           "router-id": "10.10.10.10"
         }
       }
     ],
     ...
   }

The BGP of the default VRF is part of the list of VRFs, as the entry named
``default`` (:ref:`bgp-model-mode`). A replace of the model-driven
configuration (``frr-reload.py --reload``, a ``yang-config json replace``
section, ``load replace``) with one that has no ``vrf default``, a file
without a section included, removes that BGP instance and ends its sessions.

Each loader treats the section as it treats the text:

``vtysh -b``
   Starts from no model-driven configuration. The section becomes the
   model-driven configuration, a file without one has none.

``frr-reload.py --reload``
   Replaces. mgmtd's share of the file, the section included, replaces the
   model-driven configuration first, a file without a section removes it;
   the rest of the text follows. ``--test`` says that mgmtd's share is
   replaced whole and does not show its change. ``--daemon`` is refused
   for mgmtd and every daemon that takes configuration from mgmtd. A share
   that mgmtd refuses changes nothing, the text included, and the reload
   ends 1. After a text stage that failed, the replace stays in running
   (:ref:`frr-reload`).

``vtysh -f``
   Merges. The section is merged into the model-driven configuration, a file
   without one changes none of it. A file whose divider is
   ``yang-config json replace`` replaces instead.

``vtysh -d DAEMON`` with ``-b`` or ``-f``
   With a ``DAEMON`` other than ``mgmtd`` the section is not handled: the text
   goes to ``DAEMON``, and the section is skipped without a message. The
   service scripts load the file so into a daemon they start alone. ``vtysh -d mgmtd`` loads the section.

vtysh hands mgmtd its share of a file, the lines mgmtd takes and the
section, as one load request: ``vtysh -b``, ``vtysh -f`` and ``vtysh
--load-mgmtd-replace -f FILE`` all do so. mgmtd
builds the configuration of the request apart from the candidate and commits
it in one transaction, or refuses it whole: a line it does not take, a
section that does not parse or names a top-level node that is not
model-driven, a
commit that fails. A refused request changes neither datastore, and vtysh
prints mgmtd's answer, one line with ``load-answer`` in it, and exits with
an error. The file stays as it is, and no copy of a refused section is made. Half of mgmtd's share never takes effect. A file that holds a NUL
byte is not loaded at all: vtysh says so and exits as for a file it cannot
read.

A load commits the whole model-driven part of the candidate. While a global
MD-CLI session has changes in the candidate that are not committed, the
load is refused before either datastore changes: commit or discard them
and load the file again. While another session holds a part mgmtd's load
needs, an exclusive MD-CLI session for example, or a commit runs, vtysh
waits, prints who holds it, and tries again for up to 60 seconds. A session
in a mode of the MD-CLI does not begin a load.

To the daemons other than mgmtd, ``vtysh -f`` and the startup loaders hand
the text on while they read it, line by line, and not as one transaction.
vtysh reads the whole file before it sends anything. When a daemon fails,
the load fails, and that does not roll back the changes that were
applied by then. A ``no`` line that was applied has removed its
configuration, so a load that failed this way can leave less configuration
than there was before, not only more. A line that was read is not applied for
that alone: a line that waits in a batch still depends on the commit of that
batch, which comes after the error as it comes at the end of a file, and
which applies none of its lines when it is refused. A classic daemon behind
vtysh collects the lines of commands that change YANG-modelled configuration
and commits them in batches.
``frr-reload.py`` reads the whole file through ``vtysh -m`` before it changes
anything, and changes nothing when that read fails.

``vtysh -C`` checks that the section is one JSON object in strict JSON syntax
(no comments, single quotes or trailing commas) and nothing after it.
``vtysh -m`` copies the section unchanged.

.. _md-cli-load-limits:

Limits of a load
----------------

Some IS-IS interface lines depend on their order. A line that needs IS-IS on
the interface is ignored with a message when it comes before
``ip router isis`` or ``ipv6 router isis``. Files written by FRR have the
right order.

A configuration file is guaranteed to load when FRR wrote it. In other files
a line with an error refuses the whole load and is named with its line
number. A replace removes configuration the file does not contain, also
configuration that no line of a file can express.

A written file does not say which values were set to their default. A value
that was set explicitly to its default, for example IS-IS ``metric-style
wide``, is written as nothing. Loading the written file as a replace keeps the
value as it is and drops the mark that it was set. In the other direction,
IS-IS writes its three LSP timers together on one ``lsp-timers`` line, so a
file that set only one of them sets all three when the written file is loaded,
two of them to their defaults.

A written file has no line for a block that holds nothing, for example an
``interface`` block without a line in it. Loading the written file as a
replace removes that entry from the configuration. No value changes with it.

A load or a reload is refused while the global candidate holds uncommitted
changes: commit or discard them first.

.. _md-cli-system:

This router, its logging and its key chains
===========================================

``frr-system`` holds this router as a whole: its ``name`` and
``domain-name``, ``allow-reserved-ranges``, and the ``logging`` of all its
daemons.
``frr-key-chain`` holds the key chains that BFD, IS-IS and OSPF name for
their authentication. Every daemon takes both from mgmtd::

   /configure system name r1
   /configure system logging file path /var/log/frr/frr.log
   /configure system logging file severity warning
   /configure system logging timestamp-precision 6
   /configure key-chains key-chain KC key 1 algorithm hmac-sha-256
   /configure key-chains key-chain KC key 1 key-string secret
   /configure key-chains key-chain KC key 1 send-lifetime end-time "2027-01-01T00:00:00Z"

``allow-reserved-ranges`` makes the addresses of ``0.0.0.0/8``,
``127.0.0.0/8`` and ``240.0.0.0/4`` valid for peers, next hops and routes, as
between two routers on one host that peer over loopback addresses. A
configuration file sets it in its YANG section; an address of a reserved range
in the text of the same file is taken, the load commits both at once::

   /configure system allow-reserved-ranges true

The logging is applied as a whole: each daemon makes its destinations from
the whole ``logging`` tree and from its start options (``--log``,
``--log-level``). The destinations of the start options stay beside the
configured ones and take their format: the timestamp precision and the
record options reach the file of ``--log file:`` too. ``clear log
cmdline-targets`` ends the destinations of the start options and keeps the
configured ones.

A key's lifetime is a start and an end time or a duration, both seconds
included: an unset start has always started, an unset end never comes, and
an end before its start is refused. A protocol signs with the first key, by
id, whose send lifetime holds now. ``/state`` shows ``send-active`` and
``accept-active`` of each key. A key chain is applied as a whole: its users
hear of a commit once per chain. Key strings are stored and shown as typed.
