# IMAP and SMTP Conformance

## Scope and method

This report reviews MyMail's hand-written IMAP4rev1 and SMTP implementations
against the RFCs listed below. Findings are based on the server implementation
and protocol tests. Severity is **H** for an interoperability or security risk,
**M** for a visible RFC violation, and **L** for a minor deviation. Fixable
findings begin as **Open** and will be updated as fixes and regression tests land.
Items under Known deviations are intentionally out of scope for this change.

## SMTP inbound and submission

| ID | Finding | RFC | Severity | Status |
|---|---|---|---|---|
| S1 | DATA accepts a period followed by bare LF as the end marker, creating an SMTP-smuggling risk. | 5321 §§2.3.8, 4.1.1.4 | H | Fixed |
| S2 | Missing `Received:` trace headers and hop-count loop detection. | 5321 §§4.4, 6.3 | H | Fixed |
| S3 | Final delivery does not add `Return-Path:`. | 5321 §4.4 | M | Fixed |
| S4 | Oversized DATA closes the connection instead of consuming through the terminator and replying 552. | 5321 §4.5.3.1.10; 1870 | M | Fixed |
| S5 | Dot-unstuffing applies only to lines beginning with `..`, not every line beginning with `.`. | 5321 §4.5.2 | L | Fixed |
| S6 | Enhanced status codes are sent without advertising `ENHANCEDSTATUSCODES`. | 2034 | M | Fixed |
| S7 | `VRFY` is not implemented and returns 502. | 5321 §4.5.1 | L | Fixed |
| S8 | HELO/EHLO accept a missing domain and do not reset the transaction. | 5321 §§4.1.1.1, 4.1.4 | L | Fixed |
| S9 | A nested MAIL silently restarts the transaction instead of returning 503. | 5321 §4.1.1.2 | L | Fixed |
| S10 | MAIL/RCPT parameters are ignored; `SIZE=` is not enforced and unknown parameters are accepted. | 1870; 5321 §4.1.1.11 | M | Fixed |
| S11 | Source routes are not stripped and SMTP path/length limits are not enforced. | 5321 §§4.1.2, 4.5.3.1 | L | Fixed |
| S12 | A bare `RCPT TO:<postmaster>` is not guaranteed to be accepted. | 5321 §4.5.1 | L | Fixed |
| S13 | There is no per-transaction recipient limit. | 5321 §4.5.3.1.8 | L | Fixed |
| S14 | AUTH mishandles `=` initial responses, `*` cancellation and invalid base64, and ignores authzid. | 4954 §4; 4616 | L | Fixed |

## SMTP outbound relay

| ID | Finding | RFC | Severity | Status |
|---|---|---|---|---|
| O1 | The first failed recipient aborts delivery; remote 5xx failures become 451, and partial delivery has no bounce. | 5321 §§4.2.5, 6.1; 3464 | H | Fixed |
| O2 | When a domain has no MX records, the implicit-MX A/AAAA fallback is missing. | 5321 §5.1 | M | Fixed |
| O3 | Null MX is treated as a temporary failure. | 7505 | L | Fixed |
| O4 | MX hosts with equal preference are not randomized. | 5321 §5.1 | L | Fixed |
| O5 | 8-bit content may be sent without `BODY=8BITMIME` or checking peer support. | 6152 | M | Fixed |
| O6 | The relay does not declare `SIZE=` or honor the peer's advertised size limit. | 1870 | L | Fixed |

## IMAP

| ID | Finding | RFC | Severity | Status |
|---|---|---|---|---|
| I1 | SEARCH relies on substring checks: most keys do not work, `UNSEEN` matches nothing, and `UNDELETED` includes deleted messages. | 3501 §6.4.4 | H | Fixed |
| I2 | UIDNEXT is derived from present messages and can decrease; UIDVALIDITY is fixed at 1, allowing UID reuse. | 3501 §2.3.1.1 | H | Fixed |
| I3 | SELECT/EXAMINE omit required `FLAGS`, `PERMANENTFLAGS`, and `UNSEEN` responses. | 3501 §6.3.1 | H | Fixed |
| I4 | `LIST "" ""` omits the delimiter; the reference argument is ignored and names are not escaped. | 3501 §6.3.8 | M | Fixed |
| I5 | FETCH uses substring parsing, loads bodies for `RFC822.SIZE`, lacks macros and partial ranges, applies `\Seen` incompletely, and defaults empty item lists. | 3501 §6.4.5 | M | Fixed |
| I6 | The tokenizer does not process quoted escapes and accepts literals only in APPEND. | 3501 §4.3 | M | Fixed |
| I7 | The authentication limit sends a tagged `BYE`. | 3501 §7.1.5 | M | Fixed |
| I8 | CAPABILITY includes nonexistent `APPEND`, omits `LOGINDISABLED`, and accepts literals/SASL initial responses without advertising their extensions. | 3501 §6.2.3; 7888; 4959 | L | Fixed |
| I9 | STATUS ignores the requested items and uses NO instead of BAD for syntax errors. | 3501 §6.3.10 | L | Fixed |
| I10 | STORE accepts unknown operations and reports incomplete arguments as NO instead of BAD. | 3501 §6.4.6 | L | Fixed |
| I11 | APPEND ignores date-time; APPEND/COPY auto-create missing destination mailboxes instead of returning `NO [TRYCREATE]`. | 3501 §§6.3.11, 6.4.7 | L | Fixed |
| I12 | COPY is not atomic, does not preserve INTERNALDATE, and only UID COPY returns COPYUID. | 3501 §6.4.7; 4315 | L | Fixed |
| I13 | CREATE succeeds for an existing mailbox and RENAME INBOX is refused. | 3501 §§6.3.3, 6.3.5 | L | Fixed |
| I14 | AUTHENTICATE ignores authzid and returns NO rather than BAD on cancellation. | 4616; 3501 §6.2.2 | L | Fixed |
| I15 | IDLE is refused in authenticated state, NAMESPACE is allowed before authentication, and ID returns NIL. | 2177; 2342; 2971 | L | Fixed |

## Verified conformant behaviour

- STARTTLS discards pipelined plaintext in both servers.
- EXPUNGE responses are sent in descending order and not during FETCH, STORE,
  or SEARCH.
- Outbound `writeSMTPData` normalizes line endings to CRLF and dot-stuffs.

## Known deviations

- LSUB returns all mailboxes; subscriptions are not persisted.
- IMAP keywords are unsupported.
- Outbound relay is synchronous and has no durable queue or retry mechanism.
- STARTTLS is opportunistic, with plaintext fallback.
- EHLO is not required before MAIL.
- Stored bare-LF messages are served as-is.
- CONDSTORE, QRESYNC, MOVE, SPECIAL-USE, SMTPUTF8, DSN, CHUNKING,
  MTA-STS, and DANE are unimplemented.
- The split wire protocol is unchanged.