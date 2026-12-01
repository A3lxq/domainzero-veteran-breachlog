#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: a real Samba AD
# DC (samba-tool domain provision) with a real Kerberoastable SPN, no
# Docker anywhere -- a direct translation of this box's own
# docker/entrypoint.sh. NOT safely re-runnable against an already-
# provisioned domain -- rebuild the disk from scratch
# (create-disk.sh --force) to retry.
#
# Flags are STATIC (release-secret-derived), same convention as every
# other Halcyon-series VM.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"

flag() { python3 /tmp/generate_flags.py "$1"; }

REALM="DOMAINZERO.LOCAL"
DOMAIN="DOMAINZERO"
ADMIN_BOOTSTRAP_PASSWORD="Pr0vis10n-Only-2024!"  # provisioning-only, never meant to be found by a player
ANALYST_USER="a.reyes"
ANALYST_PASSWORD="Threat-Hunter-99!"  # fixed/narrative -- leaked via the DEBUG trace line in incident-2026-1118.log
SYNC_USER="svc-reports-sync"
SYNC_PASSWORD="Autumn-Sync-2024!"  # fixed/narrative -- deliberately weak, cracked from the kerberoast hash

DECOY_USERS=(j.alvarez p.natarajan m.webb d.kowalski s.okafor t.nguyen l.fischer a.bianchi \
             k.oyelaran b.santos c.wren h.park f.dubois n.ibrahim q.delgado v.sokolov)
DECOY_PASSWORD="NotTheWeakOne#2026"

echo "== Stopping the package's own auto-started standalone smbd/nmbd/winbind =="
# Same real bug fixed building domainzero-intermediate-domainedge's
# own VM: apt's postinst for the samba package auto-starts the
# classic standalone smbd/nmbd, which collides with the real AD DC
# daemon's own embedded smbd on ports 53/445.
sudo systemctl stop smbd nmbd winbind 2>/dev/null || true
sudo systemctl disable smbd nmbd winbind 2>/dev/null || true
sudo systemctl mask smbd nmbd winbind 2>/dev/null || true
sudo pkill -9 -f '/usr/sbin/smbd' 2>/dev/null || true
sudo pkill -9 -f '/usr/sbin/nmbd' 2>/dev/null || true
sudo rm -f /run/samba/smbd.pid /run/samba/nmbd.pid

echo "[*] Provisioning the DOMAINZERO domain..."
sudo rm -f /etc/samba/smb.conf
sudo samba-tool domain provision \
    --use-rfc2307 \
    --realm="${REALM}" \
    --domain="${DOMAIN}" \
    --server-role=dc \
    --dns-backend=SAMBA_INTERNAL \
    --adminpass="${ADMIN_BOOTSTRAP_PASSWORD}" | sudo tee /tmp/provision.log >/dev/null

echo "[*] Forcing legacy (RC4) Kerberos encryption types -- MUST be set"
echo "    before samba's first start, a live reload is confirmed NOT"
echo "    sufficient (the embedded KDC only reads this at its own startup)."
sudo sed -i "/\[global\]/a kerberos encryption types = legacy" /etc/samba/smb.conf

echo "[*] Creating domain accounts..."
for u in "${DECOY_USERS[@]}"; do
    sudo samba-tool user create "$u" "${DECOY_PASSWORD}" >/dev/null
done
sudo samba-tool user create "${ANALYST_USER}" "${ANALYST_PASSWORD}" >/dev/null
sudo samba-tool user create "${SYNC_USER}" "${SYNC_PASSWORD}" >/dev/null
sudo samba-tool group add IR-Responders >/dev/null
sudo samba-tool group addmembers IR-Responders "${SYNC_USER}" >/dev/null
# The headline flag: a real SPN, making svc-reports-sync genuinely
# Kerberoastable.
sudo samba-tool spn add "HTTP/dc1.${REALM,,}" "${SYNC_USER}" >/dev/null

echo "[*] Installing samba as a real systemd service (survives reboot) =="
sudo systemctl unmask samba-ad-dc 2>/dev/null || true
sudo systemctl enable samba-ad-dc
sudo systemctl start samba-ad-dc

echo "[*] Waiting for samba to come up (plain LDAP, then LDAPS)..."
for i in $(seq 1 60); do
    if timeout 1 bash -c "echo > /dev/tcp/127.0.0.1/389" 2>/dev/null; then break; fi
    sleep 1
done
for i in $(seq 1 60); do
    if timeout 1 bash -c "echo > /dev/tcp/127.0.0.1/636" 2>/dev/null; then break; fi
    sleep 1
done
sleep 3

BASE_DN="DC=domainzero,DC=local"
ldap_set_description() {
    local cn="$1" value="$2"
    cat > /tmp/mod.ldif <<EOF
dn: CN=${cn},CN=Users,${BASE_DN}
changetype: modify
replace: description
description: ${value}
EOF
    LDAPTLS_REQCERT=never ldapmodify -x \
        -D "CN=Administrator,CN=Users,${BASE_DN}" -w "${ADMIN_BOOTSTRAP_PASSWORD}" \
        -H ldaps://127.0.0.1 -f /tmp/mod.ldif >/dev/null
}

echo "[*] Writing LDAP description attributes (flags 4, 5, 10) =="
ldap_set_description "${ANALYST_USER}" \
    "$(flag 4) -- heads up, svc-reports-sync has an SPN set (HTTP/dc1.${REALM,,}) and nobody's gotten around to rotating its password since it was provisioned."
ldap_set_description "${SYNC_USER}" "$(flag 5)"
ldap_set_description "krbtgt" "$(flag 10)"

echo "[*] Custom file shares =="
sudo mkdir -p /srv/shares/siem-exports /srv/shares/ir-case-files /srv/shares/ir-privileged-ops

sudo tee /srv/shares/siem-exports/welcome.txt >/dev/null <<EOF
Meridian Systems -- SIEM Export Archive (read-only mirror)

This share holds a rolling export of recent authentication and
directory-service events, pulled nightly for the incident-response
team's own offline analysis tooling. Nothing in here should be
considered current -- always correlate against the live directory
before acting on anything.

See case-index.txt for the current case list.

$(flag 1)
EOF

sudo tee /srv/shares/siem-exports/case-index.txt >/dev/null <<EOF
Open IR cases, most recent first:

  CASE-2026-1118  "Repeated auth failures against a helpdesk-adjacent
                    account, debug tracing left on overnight by
                    mistake -- see incident-2026-1118.log"           [OPEN]
  CASE-2026-1091  "Decommissioned test VLAN, false positive"        [CLOSED]
  CASE-2026-1077  "Phishing report, no compromise confirmed"        [CLOSED]

$(flag 2)

Reminder from last week's retro: whoever left verbose/debug logging
enabled on the DC's auth path for CASE-2026-1118 needs to turn it back
off -- it's catching far more than it should in the trace lines.
EOF

sudo tee /srv/shares/siem-exports/incident-2026-1118.log >/dev/null <<EOF
[2026-11-18 02:14:01] INFO  auth: bind attempt uid=a.reyes result=FAILURE reason=invalid_credentials
[2026-11-18 02:14:03] INFO  auth: bind attempt uid=a.reyes result=FAILURE reason=invalid_credentials
[2026-11-18 02:14:03] DEBUG auth: retry trace -- ldap_simple_bind_s(dn="CN=a.reyes,CN=Users,DC=domainzero,DC=local", pw="Threat-Hunter-99!") rc=49
[2026-11-18 02:14:06] INFO  auth: bind attempt uid=a.reyes result=SUCCESS
[2026-11-18 02:14:07] INFO  session: a.reyes opened interactive session on WKSTN-SOC-04
[2026-11-18 02:41:52] INFO  auth: bind attempt uid=svc-reports-sync result=SUCCESS (service logon)
[2026-11-18 03:00:00] INFO  scheduler: nightly SIEM export job completed, 1 file rotated

-- SOC analyst note: the DEBUG line above is exactly the kind of thing
-- this ticket exists to get fixed -- a plaintext credential sitting in
-- a log line because of a retry-tracer nobody remembered to scope
-- down to "was the attempt successful," not "what did they type."
-- $(flag 3)
EOF

sudo tee /srv/shares/ir-case-files/readme.txt >/dev/null <<EOF
Incident response case files -- svc-reports-sync / IR-Responders only.

If you can read this, the sync service account's credential has
already been recovered and is genuinely yours to use -- this isn't a
share that trusts anything softer than that.

$(flag 6)

See handoff-notes.txt for the current on-call handoff.
EOF

sudo tee /srv/shares/ir-case-files/handoff-notes.txt >/dev/null <<EOF
On-call handoff, overnight -> morning shift:

- CASE-2026-1118 still open, see the SIEM export for the raw trace.
- The sync account also sits in IR-Responders, which has its own
  dedicated share for cross-case material -- ir-privileged-ops.
  Nothing urgent waiting there right now, but check it at shift start
  regardless.

$(flag 7)
EOF

sudo tee /srv/shares/ir-privileged-ops/access-confirmed.txt >/dev/null <<EOF
Access confirmed via IR-Responders group membership.

$(flag 8)
EOF

sudo tee /srv/shares/ir-privileged-ops/notes.txt >/dev/null <<EOF
ir-privileged-ops -- gated by IR-Responders group membership, not a
per-account ACL. svc-reports-sync's own group membership is what gets
you here, not its name specifically.

$(flag 9)

Last thing on the list before closing CASE-2026-1118 out: pull
krbtgt's own directory entry and confirm nothing on it looks tampered
with. It hasn't been touched -- but check it yourself, don't just take
this note's word for it.
EOF

sudo chmod -R a+rX /srv/shares

sudo tee -a /etc/samba/smb.conf >/dev/null <<EOF

[siem-exports]
    path = /srv/shares/siem-exports
    guest ok = yes
    browseable = yes
    read only = yes

[ir-case-files]
    path = /srv/shares/ir-case-files
    guest ok = no
    browseable = no
    read only = yes
    valid users = ${DOMAIN}\\${SYNC_USER}, ${DOMAIN}\\Administrator

[ir-privileged-ops]
    path = /srv/shares/ir-privileged-ops
    guest ok = no
    browseable = no
    read only = yes
    valid users = @IR-Responders, ${DOMAIN}\\Administrator
EOF

sudo smbcontrol all reload-config >/dev/null 2>&1 || true

echo "Done."
