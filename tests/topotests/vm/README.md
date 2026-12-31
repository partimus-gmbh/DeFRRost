# Topotests in a VM

The scripts in this directory run the topotests in one QEMU/KVM virtual
machine with a selectable kernel, instead of a docker container on the
host kernel. The tests are the same netns based topotests: inside the VM
the docker runner's own scripts (`docker/inner/entrypoint.sh` and
`compile_frr.sh`) build FRR and start pytest, with the same paths as in
the container. Only the kernel and the Debian userland differ.

The VM is built from scratch from pinned inputs. Nothing from the host
goes in. The Debian userland comes from a fixed snapshot.debian.org date,
every other download is checked against a sha256 recorded here.

## Requirements

- KVM (`/dev/kvm` usable by the calling user), `qemu-system-x86_64`,
  `/usr/lib/virtiofsd`, `unshare` and `newuidmap` (util-linux, shadow)
  with a range for the user in `/etc/subuid` and `/etc/subgid`, docker
  (only for building), curl.
- `TOPOTEST_VM_DIR`: a directory with room for the images, downloads,
  build caches and logs (about 15 GB plus 3 GB per build cache). Keep it
  off tmpfs.

## Files

- `pins.conf`: Debian release and snapshot date, the builder container
  (by digest), the ExaBGP 6 Python version.
- `inputs.lock`: libyang, rtrlib, keepalived, ExaBGP 4 and 6, uv, with
  sha256 and URL.
- `kernels/<name>.lock`: the packages of one kernel, with sha256 and URL.
- `packages.txt`: the Debian packages of the rootfs, following
  `tests/topotests/Dockerfile`. Its header lists the differences.
- `requirements-*.txt`: the pip packages with hashes, generated from the
  `.in` files with `uv pip compile --generate-hashes`.
- `kernel-features.txt`, `check-kernel-config.sh`: the kernel options
  the tests need, and the check of a kernel config against them.
- `build.sh`: builds everything. `builder/` runs in the builder
  container, `guest/` runs in the VM.
- `pve.sh`, `pve.conf.example`: the Proxmox VE runner, see below.
- `run.sh`: runs one job in a VM, the counterpart of
  `docker/frr-topotests.sh`. `idmap.sh` and `rm.sh`: the id map of the
  shares, and removing what a VM wrote. `guest-sum.sh`: the guest
  scripts in the rootfs and the check that a rootfs has the current
  ones. `runner-lib.sh`: what `run.sh` and `pve.sh` share, the
  reservation of build caches and log directories.

## Rebuild

```console
export TOPOTEST_VM_DIR=/path/to/topotest-vm-dir
tests/topotests/vm/build.sh
```

This downloads and verifies the inputs (cached in
`$TOPOTEST_VM_DIR/downloads`, verified again on every run), starts the
pinned Debian builder container with its apt sources pointed at the
snapshot, and in it

1. builds the rootfs with mmdebstrap from the snapshot, then builds
   libyang, rtrlib and keepalived and installs the pip packages,
   ExaBGP 4, and ExaBGP 6 with Python 3.12 from uv,
2. turns the rootfs tarball into `out/rootfs.img` (ext4, fixed UUID,
   hash seed and timestamps),
3. unpacks every kernel into `out/kernels/<name>/` and generates its
   initramfs: busybox, the virtio and ext4 modules, and as a second
   archive all of the kernel's modules, which the init copies into a
   tmpfs on `/usr/lib/modules`. The root disk holds no part of a
   kernel, so one disk serves every kernel, and a kernel is
   `vmlinuz`, `initramfs.img`, `config` and `release`.

Then it runs the config check on every kernel and boots each one once
with `guest/kernel-probe.sh`, which creates every link type, a nexthop
object, MPLS and SRv6 routes and tc filters in a scratch namespace. The
measured boot time goes to `out/kernels/<name>/boot-seconds`, `run.sh`
derives its boot timeout from it. `out/manifest/rootfs-guest.sha256`
records the guest scripts the rootfs has (`guest-sum.sh`), read by the
builder from the rootfs tarball the image is made from: `run.sh` and
`pve.sh` refuse a rootfs with other guest scripts than their own, run
`build.sh` after changing them. `build.sh` does not publish a rootfs
whose guest scripts differ from its own checkout's (they changed
during the build). All of this happens in `out/.build`
under an exclusive lock on `out/`: the outputs move into `out/` only
after every check passed, the rootfs image together with its checksum
in `out/manifest/rootfs.img.sha256`, and the runners read `out/` under
a shared lock, so they never see one without the other.

`TOPOTEST_VM_BUILD_CPUS=N` caps the builder container at N CPUs and
its make jobs at N, its label `frr-topotest-vm.build=<out>` tells it
from other containers.
`build.sh --out DIR` builds into another directory, `--kernels "NAME..."`
builds only some kernels, `--kernel-dir NAME=DIR` adds a kernel built
elsewhere (see below, a NAME of `kernels/` takes the place of the
locked kernel), `--no-rootfs` keeps the existing rootfs. Each kernel is
given once: a name given twice, or by both options, is refused before
the build changes anything.
`out/manifest/` records the rootfs inputs (`rootfs-inputs.sha256`, when
the rootfs is built) and each kernel's inputs next to its outputs
(`kernel-<name>.inputs.sha256`, `kernel-<name>.sha256`), so it
describes what `out/` holds whatever was built when.
`out/manifest/` also has the package versions of the builder and of
the rootfs. Two builds with the same pins give the same manifest.

Debian packages are cached in `$TOPOTEST_VM_DIR/cache/apt`. apt verifies
them against the signed snapshot index, so the cache only saves the
download.

## Run tests

```console
export TOPOTEST_VM_DIR=/path/to/topotest-vm-dir
cd <frr tree>
TOPOTEST_VM_KERNEL=6.18 TOPOTEST_LOGS=$TOPOTEST_VM_DIR/logs/x \
    TOPOTEST_BUILDCACHE=x \
    <path to>/tests/topotests/vm/run.sh -n 2 --dist=loadfile bgp_evpn_mh
```

`run.sh` takes the arguments and the `TOPOTEST_*` variables of
`frr-topotests.sh`, `run.sh -h` lists them. It tests the git tree of the
current directory, so the tree under test does not need this directory.

Inside the VM, three virtiofs shares sit where the container has its
volumes: the build cache on `/root/persist`, the logs on `/tmp`, and
the FRR tree, which the guest copies into the build cache and puts on
`/root/host-frr` (read-only). The root disk is opened with
`snapshot=on`, every run starts from the built image.

The build cache is kept between runs and may hold a build of another
tree. It belongs to the runner, not to the tree under test, whose own
build script (`docker/inner/compile_frr.sh`, of any version) runs on
it. Before the job the guest (`guest/topotest-vm-job`, in both
runners) copies the tracked files of the tree by content into
`/root/persist/.topotest-tree`: a changed file gets the time it
arrives, never the time it has in its tree, so make rebuilds what an
older tree changes too. The file list is that of the working
directory: a tracked file deleted there and not yet staged is not in
it (`runner-lib.sh`), so the list matches the tree for the copy and
for the tree's own build script. The files the last tree had and this
one lacks go from the copy and from the build directory, which an
older build script syncs without deleting, so pytest never collects a
test the tree does not have. The build directory starts from scratch when the
last job did not finish, and when the tree's build recipe
(`compile_frr.sh`, `funcs.sh`) or the build options
(`TOPOTEST_SANITIZER`, `TOPOTEST_DOC`) differ from the ones it was
built with. A cache built with another rootfs
is emptied at boot (the runners pass the rootfs checksum on the kernel
command line). The guest stamps a build cache with that checksum and
empties only a stamped or an empty directory: `run.sh` refuses a
`TOPOTEST_BUILDCACHE` that holds other files.

virtiofsd runs as the calling user in a user namespace (`idmap.sh`):
guest root is the calling user, the other guest ids are the user's
subordinate ids from `/etc/subuid` and `/etc/subgid`. Ownership set in
the guest is kept, which the tests need (the router log directories
belong to the frr group, the daemons write there as frr). Files that
the daemons write therefore belong to subordinate ids on the host,
`rm.sh <path>` removes them.

The guest RAM defaults to 4 GiB plus 3 GiB per pytest worker (ASAN
builds), `TOPOTEST_VM_MEM` overrides it. Freed guest memory goes back
to the host through virtio-balloon free page reporting.

While a job runs, `socat -,raw,echo=0 UNIX-CONNECT:<socket>` gives a
root shell in the guest, the counterpart of `docker exec`. `run.sh`
prints the socket path and writes it to
`$TOPOTEST_LOGS/.topotest-vm/debug-socket`. From there `nsenter` into a
router works as in the container.

A build cache and a log directory belong to one run at a time. The run
reserves each with an exclusive lock on the directory itself before it
looks into it and holds it until the run and the VM end, a second run
of the same directory is refused before it reads or changes anything,
and `rm.sh` takes the same reservation, so it removes no directory a
run uses. Two jobs therefore never build in one cache or write their
results into one log directory, use one cache and one log directory per
parallel job.

## Select a kernel

`TOPOTEST_VM_KERNEL` (or `run-par.sh --kernel`) takes

- a name from `kernels/`:
  - `mainline`: Ubuntu mainline build of the newest mainline tag,
  - `6.18-ubuntu`, `6.12-ubuntu`: Ubuntu mainline builds of the newest
    6.18 and 6.12 LTS releases, the two newest longterm series of
    kernel.org,
  - `6.12`: the kernel of Debian stable (trixie, from trixie-security
    on snapshot.debian.org),
  - `6.18`, `7.1`: Debian's last 6.18 and 7.1 packages
    (trixie-backports, from snapshot.debian.org),
  - `pve-7.0`, `pve-6.17`: the Proxmox VE 9 default kernel series and
    the previous one, from the PVE trixie pve-no-subscription
    repository,
- or the path of a directory laid out like `out/kernels/<name>`:
  `vmlinuz`, `initramfs.img` (with the modules), `release`.

A kernel built elsewhere (a kernel tree, a bisect step) comes in with
`build.sh --no-rootfs --kernel-dir NAME=DIR`, where DIR holds
`vmlinuz` (`arch/x86/boot/bzImage`), `config` (`.config`) and
`modroot/lib/modules/<release>/` (`make modules_install
INSTALL_MOD_PATH=DIR/modroot`). build.sh makes its initramfs and
checks its config like for a locked kernel.

## Add a kernel

1. Find the packages: for Ubuntu mainline the `linux-image-unsigned`
   and `linux-modules` `.deb` of the build and their sha256 from its
   `CHECKSUMS`, for Debian the `linux-image-*-unsigned` `.deb` on
   snapshot.debian.org (from 7.x on the three packages `linux-binary`,
   `linux-base` and `linux-modules`, sha256 from the `Packages` index
   of the snapshot), for Proxmox VE the `proxmox-kernel-<ver>-pve`
   `.deb` and its sha256 from the repository's `Packages` index. Any
   `.deb` set works that holds `boot/vmlinuz-<release>`,
   `boot/config-<release>` and one `lib/modules/<release>` (or
   `usr/lib/modules/<release>`) directory.
2. Write `kernels/<name>.lock` with one `<file> <sha256> <url>` line per
   package.
3. Run `build.sh --no-rootfs --kernels <name>`. It fails when a
   checksum differs, when the config lacks an option of
   `kernel-features.txt`, or when the boot check fails.

## Logs

`TOPOTEST_LOGS` holds what the container's `/tmp` holds: `topotests.xml`
and `topotests/`. The VM adds `.topotest-vm/` with the job file, the
guest's exit code, the kernel console (`console.log`) and the virtiofsd
logs. `run.sh` and `pve.sh run` empty the directory before the job, so
everything in it is the result of that job (a job that fails before
pytest leaves no `topotests.xml`). They refuse a directory that holds
files and no `.topotest-vm/`. The job's output (build and pytest) goes to the stdout of
`run.sh`. The boot check of a kernel runs in the staging directory of
its build and logs to `out/kernels/<name>/boot-check.log` and
`boot-check/`, so parallel builds into different `--out` directories
share no file.

## Proxmox VE runner

`pve.sh` runs the same jobs in VMs on a Proxmox VE host, a small CI
for development. A VM has two disks and no network:

- the root disk is `out/rootfs.img` of `build.sh`, attached read-only.
  The guest mounts it under an overlay with a tmpfs (`PVE_TMPFS`) on
  top, so what a job writes to the root is in RAM. The VM's tag
  `frr-topotest-disk-<checksum>` records which rootfs it has, `run`
  replaces the disk of a VM that has another one (a rebuilt rootfs) and
  unlinks exactly the volume this swap detached, never another one.
- the build cache disk (`PVE_CACHE_GB`, SCSI serial `topotest-cache`)
  on `/root/persist` keeps the FRR build and the tree under test across
  boots, so a VM switches kernels without building FRR again. `run`
  adds it to a VM that lacks it. The logs of the routers
  (`/tmp/topotests`) are on it too, in `.topotest-rundir`: `pve.sh`
  names the directory in the job, `docker/inner/entrypoint.sh` empties
  it and binds it. The logs of the last job stay until the next one.
  The disk has `discard=on` (`run` adds it to a disk that says nothing
  about discard, the volume stays): the entrypoint trims it after it
  removed the old logs, so their space goes back to the storage. A
  volume that is reserved in full (no thin storage) keeps its space.
- the job comes in as an ISO on the CD-ROM drive: a 2048 byte header
  and a zstd tar of the tracked files of the tree as they are in the
  working directory (uncommitted changes included), the file list and
  the job, no file system.
- control and results go through the QEMU guest agent: `pve.sh` starts
  the job with guest-exec, follows its output, and fetches the results
  with file-read in base64 parts of 8 MiB with checksums: the junit
  XML, the exit code and the job output first, then the logs of the
  failing suites (`TOPOTEST_PVE_LOGS=all`: every log).
- the kernel boots directly (`qm set --args -kernel ...`) with its
  initramfs, from the runner's directory on the host. Another kernel
  needs nothing but other arguments.
- `qm terminal <id>` (serial0) and the VGA console are root shells, no
  login, the VM has no network.

Machine type, BIOS and controller are the PVE defaults (i440fx,
SeaBIOS), with standard VGA, VirtIO SCSI single and the agent enabled.

- `pve.conf.example` lists the settings: SSH target, VM and ISO
  storage, a directory on the host for the uploads, the VM ID range and
  name prefix, VM size, tmpfs and cache size. Copy it to
  `~/.config/frr-topotest-vm/pve.conf` (or set `TOPOTEST_PVE_CONF`) and
  keep it out of git. `pve.sh init` adds the owner token.
- `pve.sh upload` converts the rootfs to compressed qcow2 (once per
  checksum, under a lock, in `$TOPOTEST_VM_DIR/pve-upload`) and
  publishes it and the kernels on the host, once per checksum. It reads
  `out/` under the shared lock of `run.sh`. Everything goes
  into `PVE_DIR/owner-<token>/`, which pve.sh makes with an owner
  marker and refuses when the marker differs. An upload is published
  under a lock per checksum from a staging directory of its own,
  verified against its checksums on the host before it is moved into
  place and recorded in `published`. A published upload is reused,
  never replaced.
- `pve.sh create NAME` creates the VM `<prefix>NAME` with the role
  runner.
- To bring a new root image to the runners, keep the build that they use
  and make the new one in another `TOPOTEST_VM_DIR`, named by a second
  configuration file. With `TOPOTEST_PVE_CONF` set to it, `upload` and a
  `run` on one VM try the image while the other VMs keep theirs. Then the
  first file gets the new directory. The next `run` of each VM replaces
  its root disk and empties its build cache, so it compiles all of FRR.
  A `run` of the old configuration changes the VM back. Upload to every
  host before its configuration changes, or the first `run` there does it.
- `TOPOTEST_VM_KERNEL=K TOPOTEST_LOGS=DIR pve.sh run NAME [args]`
  reserves the VM, stops it, brings it to the current disks, kernel K
  and the job ISO, boots it, runs the job and unpacks the results into
  DIR, in the layout of `TOPOTEST_LOGS` of the other runners. Every job
  runs on a fresh boot (the guest refuses a second job in one boot), as
  a container starts from its image: nothing that an earlier job
  installed into the overlay, started or changed in the kernel is
  there. It prints the job output and exits with the job's exit code.
  The reservation is an SSH session that holds a lock on the host for
  the whole command, so a second `run`, `stop` or `destroy` of the VM
  is refused as busy before it changes anything. The job in the guest
  outlives a caller that is gone, so `run` stops or changes a running
  VM only after its guest reported that no job runs (`topotest-vm-job
  idle`), and refuses otherwise. `pve.sh stop` ends such a job. The
  job carries an ID, the guest answers poll and pack only for it. `pve.sh status NAME`
  shows the state, the end of the output and the guest's memory use,
  `pve.sh exec NAME COMMAND...` runs a command in the guest.
- A VM stays up after its job, for `status` and `exec`, until the next
  `run` boots it again. `pve.sh stop NAME`, `pve.sh destroy NAME`
  (VM and its ISO), `pve.sh prune-uploads` (uploads neither the current
  build nor a VM uses) and `pve.sh purge-uploads` (all uploads but the
  kernels the VMs boot) clean up, `pve.sh list` lists the VMs. Both
  remove only what `published` records, only while no run, upload,
  `create` or `builder-create` is active (these hold the uploads from
  the upload until the VM made from them exists), and only after the
  full VM inventory was read: a failed inventory leaves every file.
- `pve.sh builder-create NAME` makes a build VM for kernels from the
  Debian cloud image of `builder-image.lock`: network on `PVE_BRIDGE`,
  a disk of its own, cloud-init with the key `PVE_BUILDER_SSH_KEY` for
  the image's user `debian`, with the role builder. It prints the
  address cloud-init reports, `pve.sh builder-ip NAME` asks the guest
  agent once it is installed.

A VM is the runner's only when all checks pass: the ID is in the
configured range, the name has the prefix, the VM carries the tag
`frr-topotest-vm`, and its description is exactly the owner marker
with the token of the local configuration. Every command that changes
a VM runs these checks on the host in the same SSH call, right before
it acts, and refuses with exit code 3 when one fails or cannot be
made. Each VM also has one persistent role, the tag
`frr-topotest-role-runner` or `frr-topotest-role-builder`, set when it
is created: `run` and `status` act only on a runner, `builder-ip` only
on a builder, so no run ever touches the disk of a build VM. `pve.sh
set-role NAME runner|builder` gives a VM made before roles existed its
role, it never changes one. The job ISO of a VM is named `<prefix>vm<ID>-<owner token>.iso`,
`pve.sh` writes and removes no other file in the ISO storage. A VM in the range that fails them stops all commands. `pve.sh
check VMID` shows the result for one VM, it changes nothing.

## Later

One VM per router (munet qemu nodes) for suites that need different
kernels per node, and kernel build directories through virtme-ng, are
not done. The kernel directory form of `TOPOTEST_VM_KERNEL` is where a
virtme-ng or kernel tree build would plug in.
