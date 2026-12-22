.. _fuzzing:

Fuzzing
=======

This page describes the fuzzing harnesses of the packet parsers, how to run
them and how to add one. Familiarity with fuzzing techniques and with
`libFuzzer <https://llvm.org/docs/LibFuzzer.html>`_ is assumed.

Overview
--------

A harness is a small program under :file:`tests/fuzz/` that calls one parser of
one daemon in process. It opens no socket and starts no daemon. The daemon's
code is unchanged and holds no code for the fuzzer.

The program is built in one of two ways:

* With ``--enable-fuzzing`` it is a libFuzzer program, and all of FRR is
  instrumented for coverage and built with AddressSanitizer and
  UndefinedBehaviorSanitizer. This needs clang.
* In every other build it is an ordinary unit program.
  :file:`tests/fuzz/replay.c` is its ``main()`` and gives it the stored inputs, so
  ``make check`` runs every input that once was a finding. Such a build
  reports a memory error only if it was configured with
  ``--enable-address-sanitizer``, and undefined behavior only with
  ``--enable-undefined-sanitizer``.

Files
-----

.. code-block:: none

   tests/fuzz/common.am             what all harnesses share, includes DAEMON.am
   tests/fuzz/DAEMON.am             the harnesses of one daemon
   tests/fuzz/fuzz.h, fuzz.c        helpers: logging off, allocation counters
   tests/fuzz/replay.c              main() without libFuzzer
   tests/fuzz/test_fuzz_TARGET.c    a harness
   tests/fuzz/test_fuzz_TARGET.py   its replay with the unit programs
   tests/fuzz/TARGET.dict           its dictionary, if it has one
   tests/fuzz/seeds/TARGET/         valid inputs a run starts from
   tests/fuzz/regressions/TARGET/   minimized inputs that once were a finding

Running a harness
-----------------

.. code-block:: console

   CC=clang ./configure --enable-fuzzing ...
   make
   make tests/fuzz/test_fuzz_TARGET
   mkdir corpus
   tests/fuzz/test_fuzz_TARGET -max_total_time=900 -max_len=4096 \
       -dict=tests/fuzz/TARGET.dict corpus tests/fuzz/seeds/TARGET

New inputs go into the first directory, :file:`corpus`. If the ``clippy`` that
the build makes for itself stops in a sanitizer, give the build one of an
ordinary build with ``--with-clippy=PATH``.

Undefined behavior ends the process, like a memory error does: the harness sets
``halt_on_error=1`` for UndefinedBehaviorSanitizer itself. Four of its checks
are off because FRR's libraries fail them by design, :file:`configure.ac` names
them with the reason.

A finding is written to a file ``crash-...``. The same program replays it, with
libFuzzer or without:

.. code-block:: console

   tests/fuzz/test_fuzz_TARGET crash-...
   tests/fuzz/test_fuzz_TARGET -minimize_crash=1 -max_total_time=60 crash-...

The minimized input goes into :file:`tests/fuzz/regressions/TARGET/`, with a name
that says what it is, in the commit that fixes the defect.

Adding a harness
----------------

:file:`tests/fuzz/test_fuzz_prefix.c` is the smallest example. A harness has two
functions:

``LLVMFuzzerInitialize()``
   runs once. It calls ``fuzz_init()`` and then sets up what the parser needs of
   the daemon, for example a BGP instance and a peer.

``LLVMFuzzerTestOneInput()``
   runs once for each input and returns 0. Everything one input leaves behind is
   freed or reset before it returns. If it is not, a finding depends on the
   inputs before it and the stored file does not show it again.

If the parser takes options besides the packet (negotiated capabilities, the
address family), take them from the first bytes of the input, and say so in the
comment at the top of the harness.

``fuzz_mem_mark()`` and ``fuzz_mem_check()`` around the parser compare FRR's own
allocation counters and abort with the names of the memory types that hold more
or less than before the input. This finds objects that AddressSanitizer's leak
check does not report because a table still refers to them. A type that may keep
memory by design, for example the bucket array of a hash that grew, is excluded
in ``LLVMFuzzerInitialize()`` with ``fuzz_mem_ignore()``.

In :file:`tests/fuzz/DAEMON.am`:

.. code-block:: make

   if BGPD
   check_PROGRAMS += tests/fuzz/test_fuzz_TARGET
   else
   PYTEST_IGNORE += --ignore=fuzz/test_fuzz_TARGET.py
   endif
   tests_fuzz_test_fuzz_TARGET_CFLAGS = $(FUZZ_CFLAGS)
   tests_fuzz_test_fuzz_TARGET_CPPFLAGS = $(FUZZ_CPPFLAGS)
   tests_fuzz_test_fuzz_TARGET_LDFLAGS = $(FUZZ_LDFLAGS)
   tests_fuzz_test_fuzz_TARGET_LDADD = $(BGP_TEST_LDADD)
   tests_fuzz_test_fuzz_TARGET_SOURCES = tests/fuzz/test_fuzz_TARGET.c $(FUZZ_SOURCES)
   EXTRA_DIST += tests/fuzz/test_fuzz_TARGET.py

A dictionary is added to ``EXTRA_DIST`` as well. The Python file is a copy of :file:`tests/fuzz/test_fuzz_prefix.py`. It takes the
target from its own name and fails if the target has no stored input.
