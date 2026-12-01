# VM / OVA -- Breach Log

Guest OS: **Ubuntu Server 24.04 LTS** (official cloud image), via
QEMU/KVM + cloud-init (NoCloud). Native build -- a real Samba AD DC
(`samba-tool domain provision`), no Docker anywhere, matching this
box's own Dockerfile's package list exactly, reusing the same shared
base image every other box in this series uses.

Flags are **static**, baked in once at provisioning time from a fixed
release secret (not a per-deployment secret like the Docker build
uses) -- every copy of the exported OVA has the same flags. The
release secret itself is never committed; `organizer/release-secret.txt`
(gitignored) holds it, and `organizer/verify.py` uses it to check
submissions.

Reuses the two real bugs/fixes already found building
`domainzero-intermediate-domainedge`'s VM: the `samba` apt package
auto-starting a conflicting standalone `smbd`/`nmbd` (stopped,
disabled, and masked before `samba-tool domain provision`), and the
longer LDAPS-readiness wait loop. New here: `kerberos encryption
types = legacy` is set in `smb.conf` *before* the first samba start
(needed for a crackable RC4 TGS-REP, not AES), and a Kerberoastable
SPN (`HTTP/dc1.domainzero.local`) is added to the sync service
account via `samba-tool spn add`.

**Real, end-to-end Kerberoasting**, not a canned hash: `verify.sh`
runs `kinit`+`kvno` (plain `krb5-user` tools, not the broken
`GetUserSPNs.py` -- confirmed earlier this project that Impacket's
TGS-REQ construction hits `KRB_AP_ERR_INAPP_CKSUM` against Samba's own
KDC) to get a real ticket, then Impacket's `describeTicket.py` (its
ccache-parsing *library* code, given the ccache path as a positional
arg, not `-k`) to print the genuine `$krb5tgs$23$...` hash. The hash is
then cracked **on the host**, in a disposable `debian:12-slim` Docker
container -- not inside the guest, where hashcat fails outright
("Not enough allocatable device memory") on this box's modest 2GB RAM,
same as a real attacker would find a low-resource target unsuitable
for on-box cracking and exfiltrate the hash instead. `hashcat --show`
and `--potfile-disable` are mutually exclusive in hashcat itself
(confirmed directly: combining them errors out even after a
successful crack, which `docker run` propagates as a nonzero exit and
previously tripped this script's `set -e` with no output at all) --
`verify.sh`'s cracking step drops `--potfile-disable` entirely instead
of trying to use it on only one of the two hashcat invocations, since
each `docker run --rm` is already a brand-new disposable container
with no persisted `~/.hashcat` for a stale potfile to ever come from.

## Layout

```
vm/
    images/            base cloud image (downloaded, gitignored, large)
    cloud-init/        user-data.yaml, meta-data.yaml, network-config.yaml
                       (committed -- this IS the reproducible setup)
    seed/              generated cloud-init seed.img (gitignored)
    disks/             the VM's writable qcow2 disk (gitignored, large)
    keys/              build-only SSH keypair (gitignored -- never shared
                       with players; regenerate your own if rebuilding)
    scripts/
        box.sh                full build in one command (create -> boot
                               -> provision -> verify -> export -> OVA)
        create-disk.sh         build the disk + seed from the base image
        boot-vm.sh             start the VM (host-only networking, 2GB RAM
                               -- a real AD DC needs more than the 1GB
                               default every single-host box uses)
        stop-vm.sh             clean shutdown
        provision.sh           (host) deploy the challenge via SSH
        remote-provision.sh    (runs inside the VM) actual setup logic --
                               a direct translation of this box's own
                               docker/entrypoint.sh, no Docker involved.
                               NOT safely re-runnable against an already-
                               provisioned domain -- rebuild the disk from
                               scratch (create-disk.sh --force) to retry.
        verify.sh               proves all 10 flags work, over SSH, incl.
                               the real Kerberoasting + offline crack
        export-vm.sh            snapshot + flatten to a standalone qcow2
        export-ova.sh           package that into a standard OVA
```

## Build from source

```
cd vm
# put ubuntu-24.04-server-cloudimg-amd64.img in images/ first
# put your own ed25519 keypair in keys/ctfbuilder_ed25519[.pub],
# and reference the .pub in cloud-init/user-data.yaml
# generate a release secret: openssl rand -hex 32 > ../organizer/release-secret.txt
./scripts/box.sh
```

Or run the individual steps by hand (same sequence `box.sh` runs):
`create-disk.sh` -> `boot-vm.sh` -> `provision.sh` -> `verify.sh` ->
`export-vm.sh` -> `export-ova.sh`. `verify.sh` requires a working
Docker install on the *build host* (used only to crack the extracted
hash offline, in a disposable container -- never installed on the
guest itself).

Before committing or uploading, run `../scripts/check-flag-leak.sh`
from the repo root to confirm no real flag value ever landed in the
tracked source tree.

## Using the pre-built OVA

Download the `.ova` from this repo's Releases page, then File > Import
Appliance in VirtualBox (or Open in VMware Workstation/Fusion). Power
it on and wait for boot -- a real AD DC takes longer than a simple
single-host box, budget a couple of minutes. Find its IP (depends on
your chosen networking mode) and browse to SMB (445/139), LDAP/LDAPS
(389/636), Kerberos (88), or DNS (53).

**This is an intentionally vulnerable machine. Import it only on an
isolated network.**
