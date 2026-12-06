"""The protocol itself, with no I/O in it.

Every operation is described as a :class:`Request` - a method, URL and optional form body, a function
to parse what comes back, and the fresh secrets that must survive if the
answer is lost. The clients in :mod:`lnurlcash_kit.client` do nothing but
send the request and hand the body to the parser, which is why the sync and
async clients cannot drift apart in any way that matters.

It also means a caller with its own HTTP stack - an aiohttp service, a
requests-based script, something behind a proxy - can use this module
directly and never touch the clients at all.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import date
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .errors import (
    AmbiguousMint,
    NotePending,
    ProtocolError,
    RequestRefused,
    ServiceRejected,
    UnverifiableNote,
    classify_note_error,
)
from .fees import _MAX_SAFE_INT, MintFee, apply_mint_fee, parse_fees
from .bolt11 import decode_bolt11_amount_msat
from .note import build_note_info_url_by_hash, note_k1
from .recoverable import decode_cp1, decode_spend, is_cp1, note_id_of, note_lookup_of, verify_spend
from .secrets import generate_note_secret, hash_k1, is_preimage
from .spend import bearer_note_id, spend_domain_of
from .urls import is_allowed_service_url


@dataclass
class Request:
    """One HTTP request and everything needed to interpret its outcome."""

    url: str
    parse: Callable[[Any], Any]
    #: fresh WALLET-generated bearer preimages this request disclosed the
    #: hashes of. If the outcome is unknown they may be the only copies of
    #: notes the SERVICE has already minted, so they must ride the failure out.
    new_secrets: list[str] = field(default_factory=list, repr=False)
    #: Whether the same request may be retried after a lost answer.
    replayable: bool = False
    method: str = "GET"
    body: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Policy:
    """Certificates and mint signing keys required on protocol responses.

    The default requires a certificate for every output in a confirmed swap
    and a compressed mint signing key on note lookups. The compatibility
    option allows unsigned bearer outputs. A cp1 always requires a certificate.
    """

    require_signatures: bool = True
    require_mint_pubkey: bool = True


DEFAULT_POLICY = Policy()


def is_compressed_pubkey(value: Any) -> bool:
    """Whether ``value`` is a compressed secp256k1 point: 33 bytes hex, the
    leading byte naming which of the two y values the x coordinate stands for.

    Checked at the response rather than at the first signature check, because
    a ``mintPubkey`` that is not one verifies nothing - and the same fault
    found later looks like a forged note instead of a broken mint.
    """
    if not isinstance(value, str):
        return False
    key = value.strip().lower()
    return (
        len(key) == 66
        and key[:2] in ("02", "03")
        and all(char in "0123456789abcdef" for char in key)
    )


@dataclass(frozen=True)
class WithdrawRequestInfo:
    callback: str
    k1: str
    max_withdrawable: int
    min_withdrawable: int = 0
    default_description: str | None = None
    #: The key every certificate from this SERVICE verifies against. Only
    #: ever None when the caller passed a Policy with ``require_mint_pubkey``
    #: false.
    mint_pubkey: str | None = None
    #: the response's ``c``: the SERVICE's cs1 certificate over the note's
    #: ``hex(Q)`` and current amount, so a holder need not force a rotate just
    #: to get one. Passed on as sent and never checked here -
    #: :func:`~lnurlcash_kit.signature.verify_note_signature` is the check.
    #: None when the SERVICE sent none, as a mint with no signer does
    signature: str | None = None
    fees: MintFee | None = None
    pay_link: str | None = None


@dataclass(frozen=True)
class NoteInfoByHash:
    """What a lookup by ``p`` returns.

    Deliberately NOT :class:`WithdrawRequestInfo`: that type's ``k1`` is the
    spend, and the whole point of asking by a public name is that the caller
    already holds it and the SERVICE never sends it back. A conforming SERVICE
    omits ``k1`` here (LUD-03's convenience of echoing the queried value has
    nothing to echo), so a type promising one would be promising something no
    answer contains.
    """

    callback: str
    max_withdrawable: int
    min_withdrawable: int = 0
    default_description: str | None = None
    mint_pubkey: str | None = None
    #: as on :class:`WithdrawRequestInfo`: the note's cs1, which is what makes
    #: a lookup by cp1 enough to rebuild a verifiable note on restore
    signature: str | None = None
    fees: MintFee | None = None
    pay_link: str | None = None


@dataclass(frozen=True)
class MintAddressInfo:
    callback: str
    pay_link: str
    max_withdrawable: int
    min_withdrawable: int = 0
    #: the wire field is ``mintPubkey``, but at this endpoint it is never a
    #: note's signing key - always the SERVICE's own node identity
    node_pubkey: str | None = None
    node_alias: str | None = None
    node_uri: str | None = None
    node_color: str | None = None
    #: the wire field is ``nodeCapacity``, msat like every other amount here -
    #: suffixed on this side so a caller cannot read it as sats
    node_capacity_msat: int | None = None
    node_num_channels: int | None = None
    node_num_peers: int | None = None
    #: every address the SERVICE's node announces, each already
    #: ``node_key@host:port``. ``node_uri`` is the first of them; a node behind
    #: Tor as well as clearnet has more, and a caller that can only reach the
    #: other one needs the whole list. ``None``, never an empty list, when the
    #: SERVICE announces nothing
    node_uris: tuple[str, ...] | None = None
    #: the day the SERVICE plans to close, ISO-8601 (``"2026-12-31"``).
    #: Advance warning while there is still time to spend, deliberately not the
    #: same thing as a mint that has already stopped minting. Nothing enforces
    #: it and nothing verifies it, so it is a prompt to move notes, never a
    #: deadline to compute against. ``None`` when the SERVICE published none, or
    #: published something that is not a real calendar day
    sunset_date: str | None = None
    #: what the SERVICE says it owes, msat: every note it has issued and not
    #: burned. Its own claim about its own database, with nothing to check it
    #: against, so read it next to what the node holds rather than on its own.
    #: ``0`` and ``None`` are different answers
    outstanding_notes_msat: int | None = None


@dataclass(frozen=True)
class PayRequestInfo:
    callback: str
    min_sendable: int
    max_sendable: int
    metadata: str
    #: Present when paying this mints a bearer note: the raw LUD-17 withdraw
    #: endpoint, in either the plain or the ``lnurlw://`` spelling. The draft
    #: says "as described in LUD-17", and LUD-17 describes both, so a WALLET
    #: accepts either unchanged.
    withdraw_link: str | None = None
    mint_pubkey: str | None = None
    #: ``None`` means the SERVICE advertised no fee, which the draft says to
    #: read as fee-free rather than as unknown.
    mint_fee: MintFee | None = None
    #: LUD-12's field, and LUD-25's minting capability. A mint MUST allow the
    #: 64 characters a bearer note's hex ``h`` needs; a cp1 is 61.
    comment_allowed: int | None = None
    #: Additive ForgeSworn extension: this SERVICE also accepts the same
    #: commitment as an ``h`` parameter. Never a substitute for the mandatory
    #: comment, and anything that is not exactly ``True`` reads as false.
    mint_to_hash: bool = False

    def names_mint_output(self) -> bool:
        """Whether this SERVICE can mint a current-draft LUD-25 note.

        ``mint_to_hash`` alone cannot stand in for it: that extension is
        additive and predates the comment spelling, and a SERVICE without the
        comment capacity has nowhere to put the commitment.
        """
        return (
            self.withdraw_link is not None
            and self.comment_allowed is not None
            and self.comment_allowed >= MINT_COMMENT_LENGTH
        )

    def is_lightning_address(self) -> bool:
        return self.withdraw_link is not None and self.comment_allowed is None


#: The comment capacity minting needs: a bearer note's ``h``, 32 bytes as
#: lowercase hex. A cp1 is 61 characters, so it fits the same.
MINT_COMMENT_LENGTH = 64


@dataclass(frozen=True)
class InvoiceResult:
    pr: str
    verify: str | None = None
    #: LUD-11: absent MUST be read as True, so only an explicit False counts
    disposable: bool = True
    credit_msat: int | None = None


@dataclass(frozen=True)
class VerifyResult:
    settled: bool
    preimage: str | None
    pr: str


@dataclass(frozen=True)
class MeltResult:
    pr: str | None = None
    verify: str | None = None


@dataclass(frozen=True)
class MutationResult:
    signature: str | None = None
    change_signature: str | None = None


@dataclass(frozen=True)
class RotateResult:
    k1: str
    signature: str | None = None


@dataclass(frozen=True)
class SplitResult:
    k1: str
    change: str
    signature: str | None = None
    change_signature: str | None = None


def _with_params(url: str, params: list[tuple[str, str]]) -> str:
    """Append, never replace: a merge repeats the k1 parameter, and a callback
    may already carry parameters of its own."""
    parts = urlparse(url)
    existing = parse_qsl(parts.query, keep_blank_values=True)
    return urlunparse(parts._replace(query=urlencode(existing + params)))


def _optional_int(value: Any) -> int | None:
    """An informational count or amount, or nothing. A SERVICE that sends
    something other than a number for one is not worth failing the whole
    response over - these fields are display only."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _msat(value: Any) -> int | None:
    """An amount read exactly, or None: a JSON integer from 0 to 2^53 - 1.

    json.loads never makes a fraction an int, so 21000.5 arrives as a float
    and is refused here. A Python int has no ceiling, though, so a SERVICE
    answering 18446744073709552000 would otherwise be taken at its word. Past
    2^53 an integer is not guaranteed to mean the same number in every
    implementation (RFC 8259, section 6), so the one a SERVICE wrote need not
    be the one it meant, and it is refused rather than guessed at. The same
    bound the fee parser applies, and lnurlcash-kit too.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value <= _MAX_SAFE_INT else None


def _withdraw_amounts(body: dict) -> tuple[int, int]:
    """A withdrawRequest's maxWithdrawable and minWithdrawable, each read by
    :func:`_msat`. An absent or null minWithdrawable is zero. Anything else
    that fails the read, or a minimum above the maximum, is not a
    withdrawRequest."""
    maximum = _msat(body.get("maxWithdrawable"))
    raw_minimum = body.get("minWithdrawable")
    minimum = 0 if raw_minimum is None else _msat(raw_minimum)
    if maximum is None or minimum is None or minimum > maximum:
        raise ProtocolError("Not a withdrawRequest (unexpected response).")
    return maximum, minimum


def _optional_str_tuple(value: Any) -> tuple[str, ...] | None:
    """Non-empty strings only, and None rather than an empty tuple for a list
    that had none: a caller testing ``is not None`` and one testing ``len()``
    have to reach the same conclusion about a SERVICE that announced nothing."""
    if not isinstance(value, list):
        return None
    entries = tuple(item for item in value if isinstance(item, str) and item)
    return entries or None


def _optional_iso_date(value: Any) -> str | None:
    """A calendar day, ``YYYY-MM-DD``, and nothing else.

    A timestamp, a locale-formatted date or a typo is dropped rather than
    passed on, because the one thing a WALLET does with this is put it in
    front of a holder and a wrong date there is worse than no date.
    ``date.fromisoformat`` refuses 2026-02-31 outright rather than rolling it
    forward to March, and the re-format catches the spellings it accepts that
    are not this one."""
    if not isinstance(value, str):
        return None
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        return None
    return value if parsed.isoformat() == value else None


def _optional_signature(body: dict) -> str | None:
    """Read the note certificate if the mint offered one."""
    value = body.get("c")
    return value if isinstance(value, str) and value else None


def _reject_error(body: Any) -> None:
    """A SERVICE's ERROR is definitive. The reason is carried through exactly
    as sent, empty included - see classify_note_error for why substituting a
    friendly default here would be a bug about somebody's money."""
    if isinstance(body, dict) and body.get("status") == "ERROR":
        reason = body.get("reason")
        raise ServiceRejected(reason if isinstance(reason, str) else "")


# ---- the informational GET ----


def note_info_request(url: str, policy: Policy = DEFAULT_POLICY) -> Request:
    """Resolve a spend locally and look up the note by its public reference."""
    k1 = note_k1(url)
    try:
        spend = verify_spend(k1, spend_domain_of(url)) if k1 else None
    except ProtocolError:
        spend = None
    lookup = note_lookup_of(k1) if spend is not None else None
    if lookup is None:
        raise RequestRefused("The note does not open at this mint.")
    request = note_info_by_hash_request(url, lookup, policy)

    def parse(body: Any) -> WithdrawRequestInfo:
        info = request.parse(body)
        return WithdrawRequestInfo(k1=k1, **vars(info))

    return replace(request, parse=parse)


def note_info_by_hash_request(
    withdraw_link: str, h: str, policy: Policy = DEFAULT_POLICY
) -> Request:
    """Ask by a public output reference. The response carries no spend."""
    request_url = build_note_info_url_by_hash(withdraw_link, h)

    def parse(body: Any) -> NoteInfoByHash:
        try:
            _reject_error(body)
        except ServiceRejected as err:
            raise classify_note_error(err.reason) from None
        if not isinstance(body, dict) or body.get("tag") != "withdrawRequest":
            raise ProtocolError("Not a withdrawRequest (unexpected response).")
        callback = body.get("callback")
        if not isinstance(callback, str) or not callback:
            raise ProtocolError("The withdrawRequest has no callback.")
        maximum, minimum = _withdraw_amounts(body)
        cash = body.get("lnurlcash")
        if not isinstance(cash, dict):
            raise ProtocolError("The withdrawRequest has no lnurlcash object.")
        mint_pubkey = cash.get("mintPubkey")
        if policy.require_mint_pubkey and not is_compressed_pubkey(mint_pubkey):
            raise ProtocolError("The note has no valid lnurlcash.mintPubkey.")
        fees = parse_fees(cash)
        if fees is None:
            raise ProtocolError("The note has no valid lnurlcash.fees.")
        pay_link = body.get("payLink")
        if not isinstance(pay_link, str) or not is_allowed_service_url(pay_link):
            raise ProtocolError("The note has no valid payLink.")
        return NoteInfoByHash(
            callback=callback,
            max_withdrawable=maximum,
            min_withdrawable=minimum,
            default_description=body.get("defaultDescription"),
            mint_pubkey=mint_pubkey.strip().lower() if is_compressed_pubkey(mint_pubkey) else None,
            signature=cash["c"] if isinstance(cash.get("c"), str) and cash["c"] else None,
            fees=fees,
            pay_link=pay_link,
        )

    return Request(url=request_url, parse=parse)


def mint_address_request(url: str) -> Request:
    """LUD-25 mint address (experimental, optional). Best-effort discovery:
    most SERVICEs will not have it, and a rejection means "no extra
    information", not a failure."""

    def parse(body: Any) -> MintAddressInfo:
        _reject_error(body)
        if (
            not isinstance(body, dict)
            or body.get("tag") != "withdrawRequest"
            or not isinstance(body.get("callback"), str)
            or not isinstance(body.get("payLink"), str)
            or not isinstance(body.get("maxWithdrawable"), int)
        ):
            raise ProtocolError("Not a mint address response (unexpected shape).")
        return MintAddressInfo(
            callback=body["callback"],
            pay_link=body["payLink"],
            max_withdrawable=body["maxWithdrawable"],
            min_withdrawable=body.get("minWithdrawable", 0) or 0,
            node_pubkey=body.get("mintPubkey"),
            node_alias=body.get("nodeAlias"),
            node_uri=body.get("nodeUri"),
            node_color=body.get("nodeColor"),
            node_capacity_msat=_optional_int(body.get("nodeCapacity")),
            node_num_channels=_optional_int(body.get("nodeNumChannels")),
            node_num_peers=_optional_int(body.get("nodeNumPeers")),
            node_uris=_optional_str_tuple(body.get("nodeUris")),
            sunset_date=_optional_iso_date(body.get("sunsetDate")),
            outstanding_notes_msat=_optional_int(body.get("outstandingNotesMsat")),
        )

    return Request(url=url, parse=parse)


# ---- the mutating callback ----
#
# Every ``k1`` here may be any spend: a ck1, a cw1, or a bearer preimage. The
# SERVICE tells them apart by shape, so all pass through untouched, and one
# merge may mix them. Every output may be a bearer ``h`` or a cp1: see
# _output_param.


def _parse_success(body: Any) -> dict:
    try:
        _reject_error(body)
    except ServiceRejected as err:
        # a k1 already mid-melt rejects every other callback naming it with
        # this exact reason string, verbatim per spec
        if err.reason == "pending":
            raise NotePending(err.reason) from None
        raise classify_note_error(err.reason) from None
    if not isinstance(body, dict) or body.get("status") != "OK":
        raise AmbiguousMint(
            "The service did not confirm the operation - it may still have been applied."
        )
    return body


def _names_cp1(output: str) -> bool:
    """Whether an output was named by a ``cp1`` rather than a bearer ``h``,
    which is what decides the certificate it is owed."""
    return is_cp1(output.strip().lower())


def _require_signature(
    value: Any, policy: Policy, what: str, output: str
) -> str | None:
    """What a mutation owes for each note it mints, by the kind of note.

    ``output`` is the ``p1`` (or ``p2``) the mutation named. An output named
    by ``cp1`` is owed its ``cs1``: offline verification is the whole reason
    to name a note that way, so no policy waives it. One named by a bearer
    ``h`` is refused without a certificate only when ``require_signatures``
    asks. A certificate that is present is passed on as sent, never checked
    here: :func:`~lnurlcash_kit.signature.verify_note_signature` is the
    check.

    The mutation has already landed by the time this is called - ``status`` was
    OK - so the exception has to carry the caller's secrets out with it, or
    enforcing the spec becomes the thing that loses the money. ``new_secrets``
    is filled in by the client, which is what holds them. It stays empty after
    a ``*_with_hash`` call, whose caller supplied the output and never gave
    this library its secret.
    """
    if isinstance(value, str) and value:
        return value
    if _names_cp1(output):
        raise UnverifiableNote(
            f"The service confirmed the {what} to a cp1 output but returned no "
            "cs1 certificate, so the note it just minted cannot be verified "
            "offline. The note exists - keep the key."
        )
    if not policy.require_signatures:
        return None
    raise UnverifiableNote(
        f"The service confirmed the {what} but returned no certificate, so the "
        "note it just minted cannot be verified offline. The note exists - "
        "keep the secret."
    )


def _callback(callback: str, params: list[tuple[str, str]]) -> str:
    if not is_allowed_service_url(callback):
        raise RequestRefused("The service provided an invalid callback URL.")
    if not any(key == "k1" for key, _ in params):
        # Nothing to operate on. Worth refusing here rather than letting it
        # become a callback with no k1, whose meaning is entirely up to the
        # SERVICE - and which, read generously, could burn something the
        # caller never named.
        raise RequestRefused(
            "At least one k1 is required - there is no note to operate on."
        )
    return _with_params(callback, params)


def melt_request(callback: str, k1: str, pr: str) -> Request:
    """Melt one note using an invoice within its advertised bounds.

    A confirmed request starts the payment. Poll its verification URL for
    settlement or restoration of the original note.
    """
    if decode_spend(k1) is None:
        raise RequestRefused("A melt requires one valid spend.")
    url = _callback(callback, [("k1", k1.strip()), ("pr", pr.strip())])

    def parse(body: Any) -> MeltResult:
        ok = _parse_success(body)
        return MeltResult(
            pr=ok.get("pr") if isinstance(ok.get("pr"), str) else None,
            verify=ok.get("verify") if isinstance(ok.get("verify"), str) else None,
        )

    return Request(url=url, parse=parse, replayable=True)


def internal_transfer_request(
    pay_request: PayRequestInfo, note_domain: str, k1: str, amount_msat: int
) -> Request:
    """LUD-26's internal transfer: pay a Lightning Address at the note's own
    mint with the note itself, by sending its spend to the address's payRequest
    ``callback`` instead of asking for an invoice. The SERVICE burns the note
    and credits its full value, free of fees, to the payee's next share key,
    which the payer never learns.

    ``amount_msat`` MUST be the note's full value (``maxWithdrawable`` from its
    informational GET), within the payRequest's sendable range: to pay part of
    a note, split off the exact amount first.

    Refused, before anything is sent, unless the payRequest's ``withdrawLink``
    is on ``note_domain`` (the note URL, or the mint it lives at). Anywhere
    else this hands a bearer secret to a SERVICE that does not hold the note.
    Parse the answer with :func:`parse_internal_transfer`.
    """
    try:
        same_mint = (
            pay_request.is_lightning_address()
            and spend_domain_of(pay_request.withdraw_link) == spend_domain_of(note_domain)
            and spend_domain_of(pay_request.callback) == spend_domain_of(note_domain)
        )
    except ProtocolError:
        same_mint = False
    if not same_mint:
        raise RequestRefused(
            "That Lightning Address is not at the note's mint, so the note cannot "
            "be sent to it - pay it over Lightning instead."
        )
    if (
        isinstance(amount_msat, bool)
        or not isinstance(amount_msat, int)
        or amount_msat < pay_request.min_sendable
        or amount_msat > pay_request.max_sendable
    ):
        raise RequestRefused(
            f"{amount_msat} msat is outside what that address accepts - split the note first."
        )
    if decode_spend(k1) is None:
        raise RequestRefused("That k1 is no spend.")
    if not is_allowed_service_url(pay_request.callback):
        raise RequestRefused("The service provided an invalid callback URL.")
    body = urlencode([("amount", str(amount_msat)), ("k1", k1.strip())])
    return Request(url=pay_request.callback, parse=parse_internal_transfer, method="POST", body=body)


def parse_internal_transfer(body: Any) -> None:
    """The answer to an :func:`internal_transfer_request`. Anything but a clear
    ``OK`` or a clear refusal is ambiguous: the note may already be burned."""
    _parse_success(body)


def swap_request_with_outputs(
    callback: str,
    k1s: list[str],
    outputs: list[str],
    amounts_msat: list[int],
    policy: Policy = DEFAULT_POLICY,
) -> Request:
    """Build a form-encoded swap. The final output receives the remainder."""
    if not is_allowed_service_url(callback):
        raise RequestRefused("The service provided an invalid callback URL.")
    if not k1s or not outputs or len(amounts_msat) != len(outputs) - 1:
        raise RequestRefused("A swap needs spends and exactly one fewer amount than output.")
    if any(_msat(amount) in (None, 0) for amount in amounts_msat):
        raise RequestRefused("Every swap amount must be positive whole millisatoshis.")
    spends = [k1.strip() for k1 in k1s]
    ids = {note_id_of(k1) for k1 in spends}
    if None in ids or len(ids) != len(spends):
        raise RequestRefused("Every k1 must open a distinct note.")
    named = [output.strip() for output in outputs]
    keys = set()
    for output in named:
        if is_preimage(output):
            key = bearer_note_id(output)
        else:
            decoded = decode_cp1(output.lower())
            if decoded is None:
                raise RequestRefused("Every output must be a cp1 or a bearer hash.")
            key = decoded.hex()
        keys.add(key)
    if len(keys) != len(named):
        raise RequestRefused("Every output must name a distinct note.")
    params = [("k1", k1) for k1 in spends]
    for index, output in enumerate(named):
        params.append(("p", output))
        if index < len(amounts_msat):
            params.append(("amount", str(amounts_msat[index])))

    def parse(body: Any) -> tuple[str | None, ...]:
        certificates = _parse_success(body).get("c")
        if not isinstance(certificates, list):
            certificates = []
        return tuple(
            _require_signature(
                certificates[index] if index < len(certificates) else None,
                policy, f"swap output {index + 1}", output,
            )
            for index, output in enumerate(named)
        )

    return Request(
        url=callback, parse=parse, replayable=True, method="POST", body=urlencode(params)
    )


def rotate_request_with_hash(
    callback: str, k1: str, h: str, policy: Policy = DEFAULT_POLICY
) -> Request:
    return merge_request_with_hash(callback, [k1], h, policy)


def split_request_with_hash(
    callback: str,
    k1s: list[str],
    amount_msat: int,
    h: str,
    h2: str,
    policy: Policy = DEFAULT_POLICY,
) -> Request:
    request = swap_request_with_outputs(callback, k1s, [h, h2], [amount_msat], policy)

    def parse(body: Any) -> MutationResult:
        return MutationResult(*request.parse(body))

    return replace(request, parse=parse)


def merge_request_with_hash(
    callback: str, k1s: list[str], h: str, policy: Policy = DEFAULT_POLICY
) -> Request:
    request = swap_request_with_outputs(callback, k1s, [h], [], policy)

    def parse(body: Any) -> MutationResult:
        return MutationResult(*request.parse(body))

    return replace(request, parse=parse)


# ---- the generating variants ----
#
# Per LUD-25 the WALLET generates every resulting note itself and discloses
# only its public name: here a bearer note, whose preimage is drawn fresh and
# whose h goes out as p1 or p2. The SERVICE never sees, generates or persists
# the preimage, which is what closes the prior-holder exposure a
# SERVICE-generated replacement would otherwise reopen on every single rotate.
#
# The SERVICE certifies these bearer notes over hex(Q) when it has a signer;
# a key-path note is minted through the *_with_hash calls, naming its cp1.


def rotate_request(
    callback: str,
    k1: str,
    rng: Callable[[], str] = generate_note_secret,
    policy: Policy = DEFAULT_POLICY,
) -> Request:
    fresh = rng()
    inner = rotate_request_with_hash(callback, k1, hash_k1(fresh), policy)

    def parse(body: Any) -> RotateResult:
        result = inner.parse(body)
        return RotateResult(k1=fresh, signature=result.signature)

    return replace(inner, parse=parse, new_secrets=[fresh])


def split_request(
    callback: str,
    k1s: list[str],
    amount_msat: int,
    rng: Callable[[], str] = generate_note_secret,
    policy: Policy = DEFAULT_POLICY,
) -> Request:
    fresh = rng()
    change = rng()
    inner = split_request_with_hash(
        callback, k1s, amount_msat, hash_k1(fresh), hash_k1(change), policy
    )

    def parse(body: Any) -> SplitResult:
        result = inner.parse(body)
        return SplitResult(
            k1=fresh,
            change=change,
            signature=result.signature,
            change_signature=result.change_signature,
        )

    return replace(inner, parse=parse, new_secrets=[fresh, change])


def merge_request(
    callback: str,
    k1s: list[str],
    rng: Callable[[], str] = generate_note_secret,
    policy: Policy = DEFAULT_POLICY,
) -> Request:
    fresh = rng()
    inner = merge_request_with_hash(callback, k1s, hash_k1(fresh), policy)

    def parse(body: Any) -> RotateResult:
        result = inner.parse(body)
        return RotateResult(k1=fresh, signature=result.signature)

    return replace(inner, parse=parse, new_secrets=[fresh])


# ---- minting ----


def pay_request_request(url: str) -> Request:
    def parse(body: Any) -> PayRequestInfo:
        _reject_error(body)
        if (
            not isinstance(body, dict)
            or body.get("tag") != "payRequest"
            or not isinstance(body.get("callback"), str)
        ):
            raise ProtocolError("Not a payRequest (unexpected response).")
        metadata = body.get("metadata")
        cash = body.get("lnurlcash")
        withdraw_link = mint_pubkey = fee = None
        if isinstance(cash, dict):
            withdraw_link = cash.get("withdrawLink")
            if not isinstance(withdraw_link, str) or not withdraw_link:
                raise ProtocolError("The payRequest has no valid lnurlcash.withdrawLink.")
            mint_pubkey = cash.get("mintPubkey")
            fee = parse_fees(cash)
        elif "withdrawLink" in body:
            raise ProtocolError("The payRequest uses the old top-level withdrawLink.")
        comment_allowed = _msat(body.get("commentAllowed"))
        if withdraw_link and comment_allowed is not None and comment_allowed < MINT_COMMENT_LENGTH:
            raise ProtocolError("The mint offers no room for the required output commitment.")
        info = PayRequestInfo(
            callback=body["callback"],
            min_sendable=_msat(body.get("minSendable")) or 0,
            max_sendable=_msat(body.get("maxSendable")) or 0,
            metadata=metadata if isinstance(metadata, str) else "",
            withdraw_link=withdraw_link,
            mint_pubkey=mint_pubkey.strip().lower() if is_compressed_pubkey(mint_pubkey) else None,
            mint_fee=fee,
            comment_allowed=comment_allowed,
            mint_to_hash=body.get("mintToHash") is True,
        )
        if info.names_mint_output() and (info.mint_pubkey is None or fee is None):
            raise ProtocolError("The mint must advertise a valid signing key and fees.")
        return info

    return Request(url=url, parse=parse)


def invoice_request(pay_callback: str, amount_msat: int) -> Request:
    """A plain LUD-06 invoice request.

    Correct for paying an ordinary Lightning address; it mints nothing,
    because it names no output. To mint, use :func:`mint_invoice_request`.
    """
    url = _with_params(pay_callback, [("amount", str(amount_msat))])

    def parse(body: Any) -> InvoiceResult:
        _reject_error(body)
        if not isinstance(body, dict) or not isinstance(body.get("pr"), str):
            raise ProtocolError("The service did not return an invoice.")
        # A SERVICE answering an amount request with an invoice for a
        # DIFFERENT amount is broken or hostile. An amountless invoice passes
        # through: there is nothing to check it against here.
        invoiced = decode_bolt11_amount_msat(body["pr"])
        if invoiced is not None and invoiced != amount_msat:
            raise ProtocolError(
                f"The service returned an invoice for {invoiced} msat, "
                f"not the {amount_msat} requested."
            )
        return InvoiceResult(
            pr=body["pr"],
            verify=body.get("verify") if isinstance(body.get("verify"), str) else None,
            disposable=body.get("disposable") is not False,
            credit_msat=_msat(body["lnurlcash"].get("credit"))
            if isinstance(body.get("lnurlcash"), dict) else None,
        )

    return Request(url=url, parse=parse)


def mint_invoice_request_with_hash(
    pay_request: PayRequestInfo, amount_msat: int, h: str
) -> Request:
    """Request an invoice that quotes the credited value for a public output."""
    fee = pay_request.mint_fee
    if not pay_request.names_mint_output() or fee is None:
        raise RequestRefused("The payRequest must advertise minting and a valid fee schedule.")
    if _msat(amount_msat) is None or not pay_request.min_sendable <= amount_msat <= pay_request.max_sendable:
        raise RequestRefused("The amount is outside the mint's advertised range.")
    if apply_mint_fee(amount_msat, fee) < 1000:
        raise RequestRefused("The amount after fees must be at least 1000 msat.")
    h = h.strip().lower()
    if not (is_cp1(h) or is_preimage(h)):
        raise RequestRefused("An output must be a 32-byte bearer hash or a valid cp1.")
    inner = invoice_request(pay_request.callback, amount_msat)

    def parse(body: Any) -> InvoiceResult:
        invoice = inner.parse(body)
        if invoice.credit_msat is None or invoice.credit_msat < apply_mint_fee(amount_msat, fee):
            raise ProtocolError("The mint invoice must quote at least the credit its advertised fees give.")
        return invoice

    params = [("comment", h)]
    if is_preimage(h):
        params.append(("h", h))
    return replace(inner, url=_with_params(inner.url, params), parse=parse)


def mint_invoice_request(
    pay_request: PayRequestInfo, amount_msat: int, mint_secret: str
) -> Request:
    """Mint an invoice into a caller-held secret. Persist it before paying."""
    if not is_preimage(mint_secret):
        raise RequestRefused("A note secret must be 32 bytes of hex.")
    request = mint_invoice_request_with_hash(pay_request, amount_msat, hash_k1(mint_secret))
    return replace(request, new_secrets=[mint_secret])


def verify_request(verify_url: str) -> Request:
    """LUD-21, to learn whether a mint or melt has settled.

    Under current LUD-25 this is unconditionally safe to call and its answer
    unconditionally safe to disclose: minting is comment-bound, so the
    preimage a settled invoice reveals is settlement proof and never the
    note's credential. (It was not always so. An earlier draft keyed the note
    by the payment preimage, which made this endpoint hand out the money; that
    fallback is gone.)"""

    def parse(body: Any) -> VerifyResult:
        _reject_error(body)
        if (
            not isinstance(body, dict)
            or not isinstance(body.get("settled"), bool)
            or not isinstance(body.get("pr"), str)
        ):
            raise ProtocolError("The service returned an unexpected verify response.")
        preimage = body.get("preimage")
        return VerifyResult(
            settled=body["settled"],
            preimage=preimage if isinstance(preimage, str) else None,
            pr=body["pr"],
        )

    return Request(url=verify_url, parse=parse)


def melt_verify_request(verify_url: str) -> Request:
    """Poll a melt's opaque verification URL for its settlement state."""
    inner = verify_request(verify_url)

    def parse(body: Any) -> str:
        if isinstance(body, dict) and body.get("status") == "ERROR":
            reason = body.get("reason")
            if isinstance(reason, str) and reason.strip().lower() == "rate limited":
                return inner.parse(body)
            return "failed"
        return "settled" if inner.parse(body).settled else "in_flight"

    return replace(inner, parse=parse)
