# Domain Zero Directory -- Breach Log

![banner](banner.jpeg)

**Difficulty: Veteran tier.** The sixth box of **Domain Zero
Directory**, a new 8-tier red-team game -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating on-prem corporate red-team engagement
against the fictional "Meridian Systems" enterprise.

This box: a real Samba AD DC. A SIEM log export leaks a credential via
a DEBUG-level trace line that accidentally logged a plaintext password
during a failed bind retry; that credential's own directory attributes
hint at a Kerberoastable service account. Real Kerberoasting follows:
request a real TGS for the account's SPN and extract the ticket's
crackable `$krb5tgs$23$...` hash, cracked offline to recover the
service account's password. 10 real flags, no decoys.

A real interop finding from building this box, re-confirmed by direct
reproduction on 2026-12-31: Impacket (both 0.12.0 and 0.13.1) fails
against this Samba AD DC with `KRB_AP_ERR_INAPP_CKSUM` on every
TGS-REQ, regardless of RC4 vs AES256 etype -- and this is **not**
limited to `GetUserSPNs.py`'s own network request. The same error hits
Impacket's Kerberos *authentication* itself (confirmed via
`GetUserSPNs.py -k -no-pass` against a ccache from a real, successful
`kinit`+`kvno`), meaning the "request the TGS with real krb5-user
tools, then let Impacket's own ccache-parsing code extract the hash"
workaround previously documented here no longer actually works either
-- `kerberos encryption types = legacy` in `smb.conf` (still set,
still necessary, still must be set before Samba's first start) fixes
the protocol-level RC4 negotiation, but Impacket's own checksum
handling is broken against this Samba build independently of that
setting. **What actually works, confirmed by direct reproduction**:
the independent [`minikerberos`](https://pypi.org/project/minikerberos/)
library's `minikerberos-kerberoast` CLI, which succeeds immediately --
`pip install minikerberos`, then
`minikerberos-kerberoast "kerberos+password://DOMAINZERO.LOCAL\<user>:<password>@<kdc-ip>" DOMAINZERO.LOCAL <spn-user> -e 18`
(explicitly restricting to AES etypes with `-e 18` or `-e 17` --
minikerberos's own default etype list still includes RC4 (23), which
fails the same way Impacket's RC4 does; AES succeeds and still returns
a crackable `$krb5tgs$23$...` hash, since the target account's own key
is only stored as RC4 regardless of which etype the request itself
negotiated).

> "GHOST-0 was never closed. Whoever opened that ticket thought it was
> one account. It wasn't." — see [`STORY.md`](STORY.md) for the full
> case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/entrypoint.sh`, the per-team
`CTF_SECRET`/HMAC flag scheme) which the orchestrator pulls in as a
git submodule under its own
`boxes-src/domainzero-veteran-breachlog/`.

To build and run it standalone for testing:
```bash
cd docker
docker build -t ctf-boxes/domainzero-veteran-breachlog:latest .
docker run -d --cap-add SYS_ADMIN --cap-add NET_ADMIN \
    -e CTF_SECRET=<any-string> \
    -p 445:445 -p 139:139 -p 389:389 -p 636:636 -p 88:88 \
    -p 464:464 -p 53:53 -p 135:135 -p 3268:3268 -p 3269:3269 \
    ctf-boxes/domainzero-veteran-breachlog:latest
```

Note the required `--cap-add SYS_ADMIN --cap-add NET_ADMIN` -- a plain
`docker run` without these will fail during the AD domain provision
step.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
