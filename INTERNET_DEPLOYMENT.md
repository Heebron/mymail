# Public Internet deployment

This guide describes the work required to make a MyMail installation reachable
from the Internet for receiving mail and suitable for sending mail to other
providers. There is no single setting that makes a mail server trusted. The
deployment needs a stable network identity, correct DNS, encrypted client
access, sender-authentication records, and a good sending reputation.

Replace `example.com`, `mail.example.com`, and `<PUBLIC_IP>` with the values for
the deployment.

## 1. Establish a stable network identity

Use a host or VPS with:

- A static public IPv4 address.
- Provider permission for inbound and outbound TCP port `25`.
- A firewall that permits only the mail ports and administration ports that
  are actually needed.
- Reverse DNS (`PTR`) for `<PUBLIC_IP>` pointing to `mail.example.com`.
- Forward DNS (`A`) for `mail.example.com` pointing to `<PUBLIC_IP>`.

Do not publish an `AAAA` record until IPv6 is fully configured, including
firewall rules and reverse DNS. A broken IPv6 path can cause other mail
servers to defer or reject delivery.

Set MyMail's `hostname` to the same fully qualified hostname used by reverse
DNS. This is the name presented in SMTP and IMAP protocol responses:

```yaml
hostname: mail.example.com
```

## 2. Publish receiving DNS

For mail addressed to `example.com`, publish an MX record whose target has an
`A` or `AAAA` record of its own:

```text
example.com.          MX 10 mail.example.com.
mail.example.com.     A  <PUBLIC_IP>
```

The MX target must not be a CNAME. Confirm the records from an external network
before opening the service to the public:

```sh
dig MX example.com
dig A mail.example.com
dig -x <PUBLIC_IP>
```

Configure users with complete email addresses. They are the login IDs, and an
omitted `mailbox` defaults to that full address:

```yaml
users:
  alice@example.com:
    password_hash: ${MYMAIL_ALICE_PASSWORD_HASH}
    # mailbox: alice@example.com  # optional; this is the default
```

An `aliases` entry routes mail to an existing mailbox but does not create a
separate login account. Aliases are for delivery only: authenticated users must
send with their primary login address in `MAIL FROM` and the message `From`
header. DKIM signing therefore uses the signer for that primary address's
domain, not the alias domain. Unknown recipients at configured local or alias
domains are rejected; authenticated users may relay to external domains.

Configure `postmaster@mail.example.com` as a user or alias to an existing
mailbox. The SMTP server accepts bare `RCPT TO:<postmaster>` by resolving it to
`postmaster@mail.example.com`; ensure that address routes to a monitored mailbox.
`VRFY` replies with `252 2.5.0` without disclosing whether a recipient exists.
EHLO advertises `SIZE`, `8BITMIME`, and `ENHANCEDSTATUSCODES`; AUTH and STARTTLS
are advertised when available under the active listener's TLS policy.

## 3. Configure TLS and public listeners

Obtain a publicly trusted certificate whose SAN includes `mail.example.com`,
for example from Let's Encrypt. The systemd service runs as the unprivileged
`mymail` user, so the certificate and private key must be readable by that user
or its group. Keep the private key mode restrictive:

```sh
install -d -o root -g mymail -m 0750 /etc/mymail
install -o root -g mymail -m 0640 fullchain.pem /etc/mymail/tls.crt
install -o root -g mymail -m 0640 privkey.pem /etc/mymail/tls.key
```

The standard configuration provides:

- SMTP submission on `:587`, always requiring `STARTTLS`.
- Optional implicit-TLS SMTP submission on `:465`.
- An optional inbound SMTP listener on `:25`; it offers `STARTTLS` and gates
  `AUTH` on TLS, but accepts ordinary inbound mail without TLS.
- IMAP with `STARTTLS` on `:1143`.
- An optional implicit-TLS IMAP listener, normally `:993`.

For public client access, use settings equivalent to:

```yaml
smtp_listen: 0.0.0.0:587
smtp_cleartext_listen: 0.0.0.0:25
smtp_tls_listen: 0.0.0.0:465
imap_listen: 127.0.0.1:1143
imap_tls_listen: 0.0.0.0:993
server_certs:
  - cert: /etc/mymail/tls.crt
    key: /etc/mymail/tls.key
imap_require_starttls: true
```

The first `server_certs:` entry is the default certificate and split TLS fallback unless
a dedicated split certificate is configured. The legacy `tls_cert_file` and
`tls_key_file` fields remain supported for compatibility but are deprecated;
move an existing pair into the first `server_certs:` entry.

Expose TCP `25`, `465`, `587`, and `993` in the cloud and host firewalls. The MX
record must reach public TCP `25`. Do not expose plaintext IMAP `:1143`
publicly. If it must be reachable through a proxy, use a TLS-capable proxy or
a TCP pass-through that preserves the `STARTTLS` connection.

MyMail creates a STARTTLS SMTP submission listener, an optional implicit-TLS
SMTP submission listener, and an optional inbound SMTP listener on `:25`. The
normal deployment is to keep `:25` for server-to-server mail, require `STARTTLS`
on `:587`, and optionally offer implicit TLS on `:465` for authenticated users.
The port `25` listener advertises `STARTTLS` when TLS is configured, suppresses
`AUTH` until TLS is active, and accepts `MAIL` without TLS so that ordinary MX
delivery continues to work. Inbound transport encryption is opportunistic:
peers that do not negotiate `STARTTLS` can still send mail, but cannot use AUTH.

MyMail adds `Received:` to accepted SMTP messages and replaces `Return-Path:`
with the envelope sender on final local delivery. It rejects messages with 100
or more existing `Received:` headers and drains oversized DATA through its
terminator before returning 552. IMAP advertises `LITERAL+`, `SASL-IR`,
`NAMESPACE`, `ID`, `IDLE`, and `UIDPLUS`; when TLS is required, cleartext
CAPABILITY includes `LOGINDISABLED` and omits AUTH until the connection is
secured.

The `smtp_listen` submission listener always requires `STARTTLS` before
authentication or `MAIL`, which is appropriate for `587`. If the TLS-capable
submission listener is used for direct Internet-to-MX traffic, its mandatory
TLS policy may be incompatible with sending providers that do not support
`STARTTLS`; use `smtp_cleartext_listen` for normal inbound MX traffic.

The systemd unit supplied by the project binds as `mymail`, so direct binding
to privileged port `25` may require a firewall redirect, socket activation,
capability configuration, or a fronting proxy. Prefer a narrowly scoped
network configuration rather than running the daemon as root.

## 4. Publish sender-authentication DNS

Publish SPF for every domain used in the `From` address. For direct delivery
from this server:

```text
example.com. TXT "v=spf1 ip4:<PUBLIC_IP> -all"
@ example.com. TXT "v=spf1 ip4:<PUBLIC_IP> ~all"
```
The '~' indicates send a warning, not just deny.

If an outbound relay is used, publish the relay provider's prescribed SPF
`include` instead of, or in addition to, the server IP. Keep one SPF record per
domain; multiple SPF records are invalid.

MyMail supports DKIM-signing outbound messages when `domain`, `private_key`,
`public_key`, and `selector` are configured under `dkim` in `config.yaml`. For example:

```yaml
dkim:
  domain: example.com
  private_key: /etc/mymail/dkim.key
  public_key: /etc/mymail/dkim.pub
  selector: selector1
```

To sign mail for additional domains with their own keys, add `dkim_domains`.
MyMail uses the first address in the `From` header, chooses an exact domain
entry or the nearest parent-domain entry, and falls back to `dkim` when no
entry matches. With no fallback, an unmatched outbound message is refused with
a temporary SMTP error and a warning is logged; it is not delivered unsigned.

```yaml
dkim_domains:
  - domain: example.net
    private_key: /etc/mymail/dkim-example-net.key
    public_key: /etc/mymail/dkim-example-net.pub
    selector: selector1
```

You can generate the RSA key pair, PEM files, and DNS TXT record using `mymail-dkim`:

```sh
./mymail-dkim -domain example.com -selector selector1 -out /etc/mymail
```

Publish the corresponding DKIM TXT record at your domain's DNS:

```text
selector1._domainkey.example.com. TXT "v=DKIM1; k=rsa; p=<PUBLIC_KEY>"
```

Repeat key generation and the TXT record for every domain listed in
`dkim_domains`.

After SPF and DKIM are working, publish DMARC in monitoring mode:

```text
_dmarc.example.com. TXT "v=DMARC1; p=none; rua=mailto:dmarc@example.com"
```

Review aggregate reports, correct SPF/DKIM alignment and forwarding issues,
then consider changing the policy to `quarantine` or `reject`. TLS-RPT and
MTA-STS can be added later for transport-policy reporting and enforcement.

## 5. Choose an outbound delivery strategy

MyMail currently delivers external recipients directly to their domain's MX
hosts on TCP port `25`. The direct path:

- Uses the domain's A/AAAA records as an implicit MX when no MX records exist;
  a null MX or NXDOMAIN is treated as a permanent delivery failure.
- Tries MX hosts by preference, randomizing hosts with equal preference.
- Negotiates `SIZE` and `8BITMIME` with the peer when applicable and refuses
  messages larger than the peer's advertised limit or 8-bit messages the peer
  cannot accept.
- Attempts every recipient before responding. If some succeed and others fail,
  SMTP DATA is accepted and an RFC 3464 delivery-status report is sent to the
  envelope sender using a null reverse-path. A message with a null sender is
  never bounced. Relay remains synchronous and has no durable retry queue.
- Negotiates opportunistic outbound `STARTTLS` when advertised. Certificate
  verification results are logged but do not prevent delivery; a failed TLS
  handshake causes one reconnect to the same MX in plaintext.
- Adds DKIM signatures when DKIM is configured.

Direct delivery can be useful for controlled testing, but a new or residential
IP address may be blocked, deferred, or rate-limited even when DNS is correct.
For dependable delivery, use this arrangement:

- Receive mail directly with MyMail through the domain's MX record.
- Submit authenticated user mail to MyMail on `587`.
- Forward outbound mail through a reputable authenticated relay that provides
  DKIM signing, queueing, retries, and reputation management.

If direct delivery is required, confirm that TCP `25` is allowed in both
directions, configure PTR/forward DNS, publish SPF/DKIM/DMARC through
additional infrastructure, and build reputation gradually. Monitor temporary
failures rather than repeatedly retrying them manually.

## 6. Run the service securely

Install the provided unit and state directory, then start the daemon:

```sh
install -Dm644 deploy/mymail.service /etc/systemd/system/mymail.service
useradd --system --home-dir /var/lib/mymail --shell /usr/sbin/nologin mymail
install -d -o mymail -g mymail /var/lib/mymail
systemctl daemon-reload
systemctl enable --now mymail
```

Check the service and logs after every configuration or certificate renewal:

```sh
systemctl status mymail
journalctl -u mymail -e
```

Use bcrypt `password_hash` values rather than plaintext `password` or legacy
`password_sha256` values in the deployed configuration. Generate a hash with the
project's `mymail-password` command, pass the password on standard input, and
provide the resulting hash through a protected environment variable. The
configurable `auth_throttle`
limits shared by SMTP and IMAP authentication help limit guessing, but they do
not replace firewall rate limits, monitoring, backups, spam filtering, malware
scanning, or regular operating-system updates. Failed-authentication responses
are bounded by `response_delay_max`; this delay does not keep connections open
for the full lockout period.

## 7. Verify externally

Test from a host outside the server's network. Check DNS and TLS first:

```sh
dig MX example.com
dig A mail.example.com
dig -x <PUBLIC_IP>
openssl s_client -starttls smtp -connect mail.example.com:587 \
  -servername mail.example.com
openssl s_client -connect mail.example.com:993 \
  -servername mail.example.com
```

If public port `25` is forwarded to the TLS-capable SMTP listener, test it as
well:

```sh
openssl s_client -starttls smtp -connect mail.example.com:25 \
  -servername mail.example.com
```

Then verify all of the following:

1. A message from an independent provider reaches a configured local mailbox.
2. A user can authenticate with the full email address on `587` and read mail
   through `993`.
3. An unauthenticated session cannot relay to an external domain.
4. An authenticated submission reaches an external test mailbox, either
   directly or through the configured relay.
5. Received headers show passing SPF, DKIM, and DMARC results.
6. Logs show connection, authentication, routing, and delivery outcomes without
   exposing passwords or message contents.

Passing these checks makes the service correctly identifiable and safer to
operate; it cannot guarantee acceptance by every recipient provider. Delivery
decisions also depend on IP reputation, message content, recipient policy, and
the sender-authentication results observed by each provider.

# Checking

Send an email to: check-auth@verifier.port25.com
