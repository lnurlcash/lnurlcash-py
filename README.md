# lnurlcash-kit (Python)

LNURLcash ([LUD-25 draft](https://github.com/lnurl/luds/pull/301)) bearer
notes for Python: mint, rotate, split, merge, melt, and verify a note offline.

```bash
pip install lnurlcash-kit
```

This is an early `0.x` release tracking a **draft** spec. Pin an exact
version. This branch tracks LUD-25 and LUD-26 at `b071263`, with conformance
0.19.0.

## What a bearer note is

An ordinary [LUD-03](https://github.com/lnurl/luds/blob/luds/03.md)
withdrawRequest link whose `k1` **is** the asset:

```
lnurlw://mint.example/w?k1=<spend>&amount=<msat>
```

Whoever knows the `k1` controls the sats behind it, like a banknote. The
`amount` alongside it is only a claim by whoever encoded the note; the
authoritative value is always `maxWithdrawable` from an informational GET.
Every note is a BIP-341 taproot output key `Q`, and the `k1` is a spend of it:
see [Notes, spends and certificates](#notes-spends-and-certificates).

## Usage

```python
from lnurlcash_kit import LnurlcashClient, resolve_note_input, verify_note_signature

client = LnurlcashClient()

url = resolve_note_input(scanned)          # bech32, lnurlw://, or https
if url is None:
    raise ValueError("not a note")

info = client.fetch_note_info(url)         # what is it actually worth?
print(info.max_withdrawable, "msat")

fresh = client.rotate_note(info.callback, info.k1)   # form-encoded swap POST

# Check the mint’s certificate for the new note.
if fresh.signature is not None:
    verify_note_signature(
        fresh.k1, url, info.max_withdrawable, fresh.signature, info.mint_pubkey
    )
```

`AsyncLnurlcashClient` has the identical surface with `await`. Both accept
`timeout`, `offline`, `rng`, `policy`, `mutation_retries`, and an existing
`httpx` client:

```python
async with httpx.AsyncClient() as http:
    client = AsyncLnurlcashClient(client=http, timeout=10.0)
    info = await client.fetch_note_info(url)
```

### Bring your own HTTP stack

Everything about the protocol lives in `lnurlcash_kit.protocol`, with no I/O
in it. Each operation is a `Request` with a method, URL, optional form body,
response parser and any fresh secrets.

```python
from lnurlcash_kit import protocol

req = protocol.rotate_request(callback, k1)
body = your_http_request(req.method, req.url, req.body)  # set form content type for POST
try:
    result = req.parse(body)
except AmbiguousMint:
    save(req.new_secrets)                  # first. always.
```

That is also why the sync and async clients cannot disagree about what a
response means: neither of them decides.

## The five things that will cost you money

**1. Never let the service generate a replacement secret.** On rotate, split
and merge the *wallet* draws a fresh 32-byte preimage and discloses only its
`h = sha256(preimage)`, as `p`. A service-issued replacement has,
structurally, been seen by that service, so a "rotate" that accepts one
closes no exposure at all. This library generates them and ignores any `k1` a
non-compliant service hands back.

**2. A failed mutation is not a failure.** If a rotate times out, the service
may already have burned your input and minted the output, and the fresh
secret in your process is the only copy of that money in existence.

```python
try:
    result = client.rotate_note(callback, k1)
except AmbiguousMutation as err:
    save(err.new_secrets)                       # first. always.
    fate = client.probe_burned_note(note_url)
    # 'live'    -> nothing landed, the saved secrets are worthless
    # 'gone'    -> the burn landed, the saved secrets ARE the note
    # 'unknown' -> keep everything and try again later
```

`RequestRefused` is the opposite and safe: nothing left the process.

**3. Retry the same request after a lost answer.** Swaps send a form POST
with repeated `k1` and ordered `p` and `amount` fields. The last output
receives the remainder. A successful swap returns certificates in `c`, in
output order. The default policy requires each certificate. A confirmed
swap missing one raises `UnverifiableNote` and carries every fresh secret
the client generated. An explicit `Policy(require_signatures=False)` admits
unsigned bearer outputs for compatibility.

Both clients retry a lost swap or melt answer once by default. The retry
reuses the original request, including its outputs or `pr`. Set
`mutation_retries=0` to disable this. A custom HTTP transport should disable
its own retries.

**4. Poll a confirmed melt.** Melt uses a GET carrying `pr`. Choose an
invoice amount within the note's withdrawal bounds. The lower bound allows
a whole-sat invoice for a note with a millisatoshi remainder. The mint keeps
the remainder. Use `fetch_melt_status` on the returned verification URL to
learn whether the payment settled or restored the note.

**5. Persist the output before paying a mint invoice.** Pass the parsed
`PayRequestInfo` to `request_mint_invoice`. Read `credit_msat` from its
response before paying, and save the preimage you passed in. The payment's
Lightning preimage is separate from the note's spend.

## Seed derivation

LUD-26 derives every key-path note with plain BIP-32. Each SERVICE gets its own
root `S`, found with LUD-05's domain-hashing steps under a purpose of its own:

```
cashHashingKey   = m/139'/0
(d1, d2, d3, d4) = HMAC-SHA256(cashHashingKey, domain)[0..16] as 4 uint32
S                = m/139'/d1/d2/d3/d4
```

`d1..d4` are used **exactly as they fall**. BIP-32 reads any index `>= 2^31`
as hardened, so which of the four levels are hardened is decided by the mint's
own domain. Masking the top bit, or hardening all four, derives a different
tree and restores nothing, silently. `domain` is the string every signature at
that mint commits to: the full hostname, lowercased, with no scheme or port.

Below `S` the layout is BIP-44's `account'/chain/index`, with a third chain
for keys that may be shared:

```
S/a'/0/i       wallet:  every note the wallet mints, rotates or merges into, and a split's first output
S/a'/1/i       change:  a split's change
S/a'/2/n'      share n, exported as its cx1
S/a'/2/n'/i    note i of share n, credited by the SERVICE
```

A note's secret key is the BIP-32 private key at its path and its `Q` is
`x(sk * G)`. Accounts and shares are hardened; a note index is below `2^31`.

```python
root = derive_cash_root(seed)                       # m/139'
s = derive_service_root(root, "mint.example")       # S, from a domain, URL or host
key = derive_note_key(s, NotePath.wallet(0, i))     # NoteKey(secret_key, pubkey, output_key)
share = derive_share_node(s, 0, n)                  # S/0'/2/n', hand out its cx1 only
```

Bearer preimages are plain randomness, as LUD-25 says. They are not derived
from the seed, so back them up by other means or rotate them into a key.

`derive_note_root` / `derive_note_secret` are the pre-spec HMAC scheme this
project shipped before the draft had one. Not deprecated, because notes minted
under it are still money; just not what to mint under.
`note_info_by_hash_request` is the private lookup a restore walk should use:
asking by secret publishes the very secret being checked.

### The superseded tweak, read only

Before LUD-26 (luds `a6c4652`) note keys were tweaked off one node,
`m/139'/d1/d2/d3/d4` over the host as stored (port included), with a 64-byte
`cx1`. Notes minted that way are still money, so `legacy_branch_node`,
`legacy_cx1_of`, `legacy_derive_note_pubkey` and `legacy_derive_note_secret_key`
reproduce those keys, for finding and sweeping them into LUD-26 keys. The
purpose is `LEGACY_PURPOSE_WALLET` (0), `LEGACY_PURPOSE_CHANGE` (1),
`LEGACY_PURPOSE_LIGHTNING_ADDRESS` (2), or `None` for the scheme before
purposes. Nothing new is ever derived or registered this way.

## Notes, spends and certificates

Every LUD-25 note is a BIP-341 taproot output key `Q`, written `cp1…`, and a
mint files it under `hex(Q)`. A `k1` is a spend that opens one:

- **A bearer note's preimage**, 64 hex. The note is the one-leaf hashlock
  `OP_SHA256 <h> OP_EQUAL` under BIP-341's NUMS key, so the preimage is the
  short form of its script-path spend, and `h = sha256(preimage)` is the short
  form of its `cp1`. It signs nothing, so it spends its note at any mint.
- **A `ck1`**: `Q` and a BIP-340 signature by `Q` over the key-path sighash of
  a fixed, never-broadcast transaction whose prevout is bound to the mint's
  domain. It spends its note at that mint and nowhere else.
- **A `cw1`**: a leaf, its control block and the witness the leaf consumes,
  for any script tree. `Q` is recomputed from the control block.

```python
spend = verify_spend(k1, note_url)   # opens which Q, at this mint? None if nothing
note_id_of(k1)                       # hex(Q): compare notes by this, never by k1
note_lookup_of(k1)                   # h or cp1, for note_info_by_hash_request
```

A key-path note's key comes from the seed, and its `ck1` needs the mint's
domain, which every call takes as a URL or a bare host and reduces to the
lowercase hostname (`spend_domain_of`):

```python
from lnurlcash_kit import (
    NotePath, cash_node_to_cx1, decode_cx1, derive_cash_root, derive_note_key,
    derive_note_pubkey, derive_service_root, derive_share_node, encode_ck1,
    encode_cp1, encode_cx1, sign_note_ownership,
)

s = derive_service_root(derive_cash_root(seed), "mint.example")
key = derive_note_key(s, NotePath.wallet(0, i))
ck1 = encode_ck1(sign_note_ownership(key.secret_key, "mint.example"))  # spends at mint.example only

# a share is a watch-only export: 65 bytes, chain code then compressed point
share = derive_share_node(s, 0, n)
cx1 = encode_cx1(cash_node_to_cx1(share))                  # 113 characters
q = derive_note_pubkey(decode_cx1(cx1), j)                 # CKDpub, what a mint credits

client.rotate_note_with_hash(callback, ck1, encode_cp1(key.output_key))  # sent as p; its cs1 is owed
```

All-zero `aux_rand` makes a `ck1` a deterministic function of the key and the
domain, so seed recovery reproduces it byte for byte. `ck1`s signed before
spends moved onto the sighash (over `sha256("LNURLcash")`, over the raw
string, or the 65-byte recoverable ECDSA shape) are still read, and
`verify_spend` and `recover_note_ownership_pubkey` report them as `legacy`:
rotate those notes into a current `ck1`.

`encode_cw1`, `decode_cw1`, `output_key_of_cw1` and `bearer_cw1` handle
script-path spends; `key_path_sighash`, `script_path_sighash` and
`spend_sig_msg` give the hash a signer inside a leaf needs. There is no script
interpreter: a bearer hashlock is the one leaf this library evaluates, and any
other `cw1` is checked for structure, `Q` and LUD-25's leaf rules
(`check_leaf_policy`), then reported as `unevaluated`. The mint judges its
witness, and its time claim against its own clock (`check_time_claim`
predicts the answer).

A certificate, `cs1…`, carries the amount in its prefix by BOLT 11 amount
rules and signs `LNURLcash:<domain>:<amount_msat>:<hex(Q)>:<t>`, so it names the
one mint on that domain. The recovery ID (0 to 3) precedes the four-byte timestamp. A recipient checks a
note offline from its URL alone:

```python
amount, certified = verify_note_url(note_url, mint_pubkey)
# or piecewise:
certified = verify_note_signature(k1, note_url, amount_msat, cs1, mint_pubkey)
```

Both return a `Certification`: `CERTIFIED_OVER_Q`, as LUD-25 specifies;
`CERTIFIED_OVER_LEGACY_Q` for a certificate over `hex(Q)` from before timed certificates (a mint should re-issue `c`);
`CERTIFIED_OVER_HASH` for a bearer note certified over its `h` by a mint from
before notes were keyed by `Q`; or `NOT_CERTIFIED`, the only falsy one.
`verify_note_signature` checks that `k1` opens its note at the URL's domain
first. For a watcher that holds no spend, `check_note_certificate` takes a
`cp1` or a bearer `h`, and `verify_note_signature_hash` a `hex(Q)` (current
certificates only, as a `bool`); `verify_legacy_note_signature_hash` reads the
old messages. A certificate proves issuance, not that the note is still
outstanding: rotate a received note once online.

`encode_cs1_with_amount(amount_msat, signature, signed_at)`, `decode_cs1_with_amount` and `is_cs1_with_amount`
are the current wire API; the fixed-prefix `encode_cs1`, `decode_cs1` and
`is_cs1` remain for legacy certificates, and `decode_any_cs1` and
`is_any_cs1` accept either.

On the wire, a spend goes anywhere a `k1` does. An output, a `cp1` or a
bearer `h`, goes as `p` in the form body of a swap, as `p` on a lookup,
and as the comment on a mint invoice (a bearer `h` also as `h`, for mints that
took that parameter first). A `cp1` whose key is not a curve point is refused
before anything is sent.

A registered Lightning Address (LUD-26) is proved by the share's own key, a
BIP-340 signature over a tagged hash with tag `LNURLcash/<action>` and message
`<domain>:<username>:<cx1>`. Unregister omits the `cx1`.

The username is lowercased; the `cx1` binds the proof to the share it puts on
file, and the domain to the one SERVICE. `address_proof_message`,
`address_proof_digest` and `sign_address_proof(share_secret_key, action,
domain, username, cx1)` build and sign them, and `verify_address_proof` is the
SERVICE's check against `x(P)` of the signer's `cx1`. An update's PUT carries
an `update` proof by the key on file and a `register` proof by the new share.

Mint fees come from `lnurlcash.fees` (`base_msat` and `ppm`). Address
registration quotes its fee in the returned invoice. To pay a Lightning
Address at the note's own mint, `internal_transfer_request` builds a form
POST and `parse_internal_transfer` reads the answer.

Three things worth knowing:

- **The root is the spec's literal path.** `S` is `m/139'/d1/d2/d3/d4` over
  the domain, with the hashing key at `m/139'/0`. A host with a port derives
  from its bare hostname now; a wallet that hashed `localhost:3338` before
  sees a different tree, and `legacy_branch_node` still reaches the old one.
- **A `cx1` links every note on its share.** It cannot spend anything, but
  whoever holds it can list every key on the share and ask the mint about
  each one. Register one with a mint and that mint sees everything paid to the
  address. Use a fresh share for every party, and rotate received notes into
  wallet notes promptly: a leaked note key together with its `cx1` exposes
  every other note still on that share.
- **Compare notes by `note_id_of`.** `fetch_note_info` checks the spend locally
  and sends its public reference.

**A tree rooted in a Nostr key.** This one is ours, not LUD-25's. A holder
with no BIP-39 words, such as a hardware signer that keeps only its identity
key, can still be paid to keys of its own. `derive_nostr_service_root(secret_key,
domain)` takes `S` from the key behind the lightning address's npub:
`HMAC-SHA256(key = secret key, msg = "LNURLcash/nostr-seed")`, then LUD-26's
tree above unchanged. heartwood-esp32 derives the same tree on the device, so
its notes come back from the nsec without the device. A mint sees an ordinary
`cx1` either way.

Both are graded against lnurlcash-conformance's `vectors/part2.json` and
`vectors/nostr-seed.json`: every account, share, key, signature, certificate
and string in them, and the superseded tweak's keys. The spends are graded
against `vectors/spends.json`, and all of it against
`vectors/spec-vectors.json`, the numbers LUD-25's and LUD-26's own vector files
publish.

## Errors

| Class | Means |
| --- | --- |
| `RequestRefused` | nothing was sent. The note is untouched. |
| `ServiceRejected` | processed and refused. Definitive. |
| `NotePending` | a melt is in flight on this `k1`. Retry. |
| `NoteSpent` | authoritative: already burned. LUD-25's exact `already in use` lands here, since a SERVICE answers a burned note with it; it also refuses an output that is already somebody's note, so `is_already_in_use(err)` matches it in either reading. |
| `OutputInUse` | lnurl-mint's older `Output already in use.`: an output you named is taken. Nothing burned; name a fresh one. |
| `NoteUnknown` | the service does not recognise it. |
| `AmbiguousMint` | outcome **unknown**. Assume nothing. |
| `AmbiguousMutation` | as above, carrying `.new_secrets`. |
| `UnverifiableNote` | the mutation **landed** without a certificate it owed: for an output named by `cp1`, or by a bearer `h` under `require_signatures=True`. The note is real; carries `.new_secrets`. |
| `ProtocolError` | a non-mutating response did not match the spec, including a `withdrawRequest` with no `mintPubkey` (unless `require_mint_pubkey=False`). |

Branch on the class, never on the message.

`new_secrets_of(err)` reads the fresh secrets off any exception that could
describe a mutation the service applied: ambiguous, unverifiable, or a
spent-or-unknown refusal. A refusal on policy grounds burned nothing and
carries nothing.

## Scope

This library speaks the protocol. It does not store notes, hold keys, manage
a balance, pay invoices, or run a mint. Storage and key management are yours,
and they are where most of the remaining risk lives — see
[THREAT-MODEL.md](THREAT-MODEL.md).

Amounts are integers in **milli-satoshis**, everywhere, with no exceptions.

## Provenance

The reference implementations, both dni's, both MIT:

- [lnurl-mint](https://github.com/dni/lnurl-mint) — the reference service
- [lnurl-wallet](https://github.com/dni/lnurl-wallet) — the reference wallet

This library is a Python implementation of the same protocol, following that
wallet's protocol layer and checked against the same
[conformance vectors](https://github.com/lnurlcash/lnurlcash-conformance)
as its TypeScript, Rust and Go siblings — and against the same adversarial
mock mint, which can be told to drop a connection mid-mutation, sign in the
wrong byte order, lie about a note's value, or never settle a melt.

The wider ecosystem — wallets, mints, hardware and hosted services — is
indexed in [awesome-lnurlcash](https://github.com/lnurlcash/awesome-lnurlcash).

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

The suite needs `node` and a checkout of `lnurlcash-conformance` alongside
this repo (or `LNURLCASH_CONFORMANCE` pointing at one).

## License

MIT.
