.. _md-cli:

*****************************
The MD-CLI and the legacy CLI
*****************************

vtysh has two command line engines.

The **legacy CLI** is the CLI FRR always had: every configuration command
takes effect at once. It configures every YANG module that is not
model-driven.

The **MD-CLI** (model-driven CLI) edits a candidate configuration and applies
it with a commit. Its commands come from the YANG schema of the model-driven
modules, so every node of such a module can be configured and read, and
nothing else. Its workflow follows the model-driven CLI of Nokia SR OS:
configuration modes, a context that moves through the tree, ``compare``,
``validate``, ``commit`` and ``info``.

Every YANG module has one owner. A module that carries the ``model-driven``
extension of :file:`frr-cli.yang` belongs to the MD-CLI, every other module
to the legacy CLI. Today the model-driven modules are ``frr-services``,
``frr-cli``, the BGP modules ``frr-bgp``, ``frr-bgp-policy``, ``frr-bgp-bmp``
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

   /configure services l3vpn "T10" vrf t10
   /configure services l3vpn "T10" vpls "bd100" domain "dc" evpn vni 100

``?`` lists the words that may follow, with the description of each YANG
node, and the tab key completes a word, list keys of the candidate
included.

A leaf-list takes ``[a b]`` to replace all of its values in that order, a
single value adds one.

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

.. clicmd:: edit <create|delete|merge|replace|remove> XPATH [json|xml] [DATA]

   Apply a YANG data tree at an xpath, as a NETCONF or RESTCONF edit does.
   The xpath must name a node of a model-driven module. The rest of the line
   is the data, JSON unless ``xml`` is given.

.. clicmd:: load <merge|replace> FILE

   Merge or replace the model-driven configuration of the candidate with a
   JSON file. mgmtd reads the file, so the path is one mgmtd can read. An
   empty file is no configuration.

.. clicmd:: rollback SLOT

   Put the model-driven part of a record of mgmtd's commit history into the
   candidate. ``show mgmt commit-history`` lists the slots, 0 is the newest.
   The legacy configuration is not touched, a commit applies the result.

``edit``, ``load`` and ``rollback`` work in the exclusive and global modes,
change only the model-driven modules of the candidate, and are refused whole
when a change would reach a module of the legacy CLI.

Compare, validate, commit
=========================

.. clicmd:: compare [flat|full-context|summary]

   Show the difference between running and the candidate below the context,
   ``+`` for what the candidate adds, ``-`` for what it removes, ``~`` for a
   member of an ordered list that moved, with the member now before it.
   ``flat``
   gives each line its path from the context, ``full-context`` its absolute
   path, ``summary`` the counts only. The counts take each list entry, each
   presence container and each leaf and leaf-list value that the
   difference adds, removes or changes once: a new list entry with three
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

``/state`` holds the operational state of the model-driven modules, read
with ``info`` like the configuration.

``show`` and ``/show`` run the show commands of the legacy CLI. A whole
command runs, the start of one becomes a context (``/show ip``) in which the
rest of the command is typed.

Commits of the two engines
==========================

Each engine has its own lock of the candidate and of running. A commit
commits only the modules of its own engine: a legacy command never takes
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

- A command whose change reaches a model-driven module is refused before it
  changes anything, in every daemon and in every input (a terminal,
  ``vtysh -c``, ``vtysh -f``, the startup file, a daemon's own file)::

     % frr-services is model-driven, the MD-CLI configures it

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
     "frr-services:services": {
       "l3vpn": [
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
   }

The BGP of the default VRF is part of ``frr-services``, as the l3vpn named
``default`` (:ref:`bgp-model-mode`). A replace of the model-driven
configuration (``frr-reload.py --reload``, a ``yang-config json replace``
section, ``load replace``) with one that has no ``l3vpn default``, a file
without a section included, removes that BGP instance and ends its sessions.

Each loader treats the section as it treats the text:

``vtysh -b`` and mgmtd's own file at startup
   Start from no model-driven configuration. The section becomes the
   model-driven configuration, a file without one has none. The per-daemon
   files mgmtd reads at startup add up: each section merges into those of
   the files read before it, as their text does.

``frr-reload.py --reload``
   Replaces. The section replaces the model-driven configuration, a file
   without a section removes it. ``--test`` prints the section to load under
   ``YANG Section To Load``. With ``--daemon`` other than ``mgmtd`` the
   section is not handled. A section that is not one JSON object is not
   loaded: the text part is, the reload fails and keeps the section in
   ``FILE.yang-rejected``. After a text stage that failed, the section is
   not sent and is kept there as well (:ref:`frr-reload`).

``vtysh -f``
   Merges. The section is merged into the model-driven configuration, a file
   without one changes none of it. A file whose divider is
   ``yang-config json replace`` replaces instead: frr-reload hands the
   section to vtysh so, and ``--test-reset`` prints it so.

``vtysh -d DAEMON`` with ``-b`` or ``-f``
   With a ``DAEMON`` other than ``mgmtd`` the section is not handled: the text
   goes to ``DAEMON``, the section is skipped without a message and
   ``FILE.yang-rejected`` is left as it is. The service scripts load the file
   so into a daemon they start alone. ``vtysh -d mgmtd`` loads the section.

A load commits the whole model-driven part of the candidate. While a global
MD-CLI session has changes in the candidate that are not committed, the
section is refused before either datastore changes: commit or discard them
and load the file again.

A load holds every part of mgmtd's candidate and running, of both engines,
from ``configure terminal file-lock`` to the end of its configuration mode.
Nothing of another session comes between its text and its section: an
MD-CLI change or commit, a native client's lock, edit or commit and a
legacy command of another session are refused meanwhile and name the
session of the load, and the initial configuration of a backend waits for
it. A load does not begin while another session holds a part, an exclusive
MD-CLI session for example, or a commit runs: vtysh waits and prints who
holds it. A part of the load that fails (its text or its section) ends the
hold at once, so another session works without waiting for the load to
leave, and mgmtd takes no further part of that load: a section sent after
a failed text is refused. mgmtd takes a section only in such a load, after
the end of its text, and once.

vtysh applies the section in a commit of its own after the text, mgmtd adds
the section of its own file to its one startup commit. When the section is
refused (it does not parse, names a module that is not model-driven, or its
commit fails), the text part stays applied and the section is saved to
``FILE.yang-rejected`` next to the file, so that a later ``write memory``
cannot lose it. vtysh prints where it saved it, mgmtd logs it. A file with a
section fails the same way when mgmtd does not run.

When the commit of the text part fails (a daemon refuses it, or running
changed while its lines waited), the file is not loaded: vtysh does not send
the section, saves it to ``FILE.yang-rejected``, says that the commit of the
text part failed and exits with an error. Half a file never takes effect
this way. ``vtysh -b``, ``vtysh -f`` and ``copy FILE running-config`` all do
so. A line that fails on its own, such as an unknown command, does not stop
the section: the rest of the text is committed, the section is loaded, and
the load fails at its end. ``vtysh -b`` and ``vtysh -f`` hand the file to
each daemon in a process of its own, and the process that sends the section
sees the commit of the text that goes through mgmtd only. A daemon that is
no backend of mgmtd and refuses its text fails the load, but does not keep
the section from being loaded.

``vtysh -f`` and the startup loaders hand the text on while they read it, line
by line, and not as one transaction. When the file cannot be read to its end,
the load fails, and the read error does not roll back the changes that were
applied by then. A ``no`` line that was applied has removed its
configuration, so a load that failed this way can leave less configuration
than there was before, not only more. A line that was read is not applied for
that alone: a line that waits in a batch still depends on the commit of that
batch, which comes after the error as it comes at the end of a file, and
which applies none of its lines when it is refused. mgmtd keeps every line it
takes from vtysh for one commit. A classic daemon behind vtysh, and mgmtd
reading its own startup files, collect the lines of commands that change
YANG-modelled configuration and commit them in batches.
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

The classic command ``allow-reserved-ranges`` (``frr-host``) still sets the
same thing, one model at a time: a commit that leaves the host settings held
by both ``frr-host`` and ``frr-system`` is refused, from either side, and the
refusal names a node of each. A change that moves the setting from one model
to the other in one commit is taken.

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
