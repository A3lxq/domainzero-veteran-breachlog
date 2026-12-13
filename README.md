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
`kinit`+`kvno` (standard krb5-user tools) request a real TGS, and
Impacket's own ccache-parsing code extracts the ticket's crackable
`$krb5tgs$23$...` hash, cracked offline to recover the service
account's password. 10 real flags, no decoys.

A real interop finding from building this box: Impacket's own
`GetUserSPNs.py` fails against this Samba AD DC with
`KRB_AP_ERR_INAPP_CKSUM`, even though the underlying Kerberos protocol
mechanism is proven to work via plain `kinit`/`kvno`. The fix,
confirmed by direct reproduction: `kerberos encryption types = legacy`
in `smb.conf`, set **before** Samba's first start (a live reload via
`smbcontrol`/`SIGHUP` was tried and confirmed **not** sufficient --
Samba's embedded KDC only reads this setting at its own startup).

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
