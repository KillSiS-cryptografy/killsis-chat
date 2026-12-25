# killsis-chat

End-to-end encrypted chat with a dumb relay. The relay forwards ciphertext and queues it for offline users, it never sees plaintext or private keys. Python, one file, `cryptography` is the only dependency.

## How it works

Every user has two long-term keys: Ed25519 for signing, X25519 for key agreement. Your public card (`data/card.json`) is what you share with contacts.

When both sides are online, the client does a handshake through the relay: fresh ephemeral X25519 keys both ways, signed with the identity keys, mixed with the static DH result, run through HKDF. Each direction then has its own chain key that ratchets forward per message (HMAC), so old message keys are gone even if the current state leaks. Every `rekey_every` messages the sender throws a new ephemeral into the encrypted payload and both sides mix a fresh DH secret into the chains. That part is ratchet-lite, not the full Signal double ratchet, be aware.

If the peer is offline, the message is sealed to their static X25519 key with a one-off ephemeral (like a sealed box), signed, and queued on the relay until they show up or `queue_ttl_hours` passes. Sealed messages do not have forward secrecy against a later identity-key compromise. Live sessions do, for past messages.

Messages are padded to size buckets from config before encryption, so the relay does not learn exact lengths. Local history and the identity file are encrypted with a password-derived key (scrypt + AES-256-GCM).

## Run it

Start a relay somewhere both of you can reach:

```
python chat.py relay --host 0.0.0.0 --port 7788
```

Each person creates an identity and shares the card file:

```
python chat.py init alice
python chat.py add-contact bob-card.json
python chat.py contacts
```

`contacts` prints the fingerprint. Compare it with the other person over a channel you already trust (voice, in person). If it does not match, someone swapped keys and nothing else here saves you.

Send and receive:

```
python chat.py send bob "salut"
python chat.py listen
```

Point clients at your relay in `config.json` (copy `config.example.json`), or with `KILLSIS_CHAT_CONFIG`. Password can come from `KILLSIS_CHAT_PASSWORD` if you do not want the prompt, think about whether that fits your threat model.

Windows builds: GitHub Actions compiles `killsis-chat.exe` and `killsis-relay.exe` on every push, grab them from the run artifacts or from Releases on version tags. Locally, `build.bat` does the same. The relay exe is the same program, run it as `killsis-relay.exe relay`.

## What the relay learns

Be honest about this part. The relay sees: usernames, who talks to whom, when, how often, and padded message sizes. It does not see content or keys. If metadata is your problem, run your own relay and put it behind Tor or a VPN, the protocol does not hide network addresses from the relay operator.

## Limits

- No group chat, one-to-one only.
- No multi-device. Your identity is one file, lose the password and it is gone.
- The relay trusts the username you register with, there is no account password. Anyone can register a name that is offline and receive its queued sealed mail, but they cannot decrypt it without the identity key. Live handshake impersonation fails signature checks against the contact card you pinned.
- Rekey assumes messages are processed in order; a dropped rekey ack can desync a session, restart it by sending again.
- This is a small auditable codebase, not Signal. For high-risk use, use Signal.

## Tests

```
pip install -r requirements.txt
python tests/test_chat.py
```

Covers handshake roundtrip, tamper rejection, forged hello, fingerprint stability, padding buckets, rekey, sealed offline delivery through a real relay on localhost, that queued relay storage contains no plaintext, and history/identity wrong-password failure.

MIT license.
