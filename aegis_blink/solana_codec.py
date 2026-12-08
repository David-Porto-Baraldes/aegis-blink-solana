"""Pure-stdlib Solana binary codecs: Base58, SPL Mint 82-byte decoder, and Legacy Memo Transaction builder."""

from __future__ import annotations

import base64
import hashlib
import struct
from typing import Any

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_MAP = {ch: idx for idx, ch in enumerate(BASE58_ALPHABET)}

# Official Solana SPL Token Programs & Memo Program v2
SPL_TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
SPL_TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
SPL_MEMO_PROGRAM_ID = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
WRAPPED_SOL_MINT = "So11111111111111111111111111111111111111112"


def b58encode(data: bytes) -> str:
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    raw = bytes(data)
    leading_zeros = len(raw) - len(raw.lstrip(b"\x00"))
    num = int.from_bytes(raw, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(BASE58_ALPHABET[rem])
    return ("1" * leading_zeros) + "".join(reversed(chars))


def b58decode_32(addr: str) -> bytes:
    """Decode a Solana Base58 address or blockhash and enforce exact 32-byte length."""
    if not isinstance(addr, str) or not (32 <= len(addr.strip()) <= 44):
        raise ValueError("Invalid Solana Base58 address length")
    s = addr.strip()
    leading_zeros = 0
    for ch in s:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    num = 0
    for ch in s:
        val = BASE58_MAP.get(ch)
        if val is None:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + val
    body = b"" if num == 0 else num.to_bytes((num.bit_length() + 7) // 8, "big")
    out = (b"\x00" * leading_zeros) + body
    if len(out) != 32:
        raise ValueError(f"Expected 32-byte Solana public key/hash, got {len(out)} bytes")
    return out


def is_valid_solana_pubkey(addr: str) -> bool:
    try:
        b58decode_32(addr)
        return True
    except Exception:
        return False


def decode_spl_mint_account(raw_data_b64: str, owner_program: str = SPL_TOKEN_PROGRAM_ID) -> dict[str, Any]:
    """
    Deterministically decode the 82-byte binary layout of a Solana SPL Token Mint account
    (or Token-2022 base Mint header, whose first 82 bytes share the exact C-struct layout):
      - [0..4]   uint32 LE : mintAuthorityOption (0 = None/Renounced, 1 = Active)
      - [4..36]  32 bytes  : mintAuthority pubkey
      - [36..44] uint64 LE : total supply in atomic units
      - [44]     uint8     : decimals
      - [45]     uint8     : isInitialized (1 = True)
      - [46..50] uint32 LE : freezeAuthorityOption (0 = None/Disabled, 1 = Active)
      - [50..82] 32 bytes  : freezeAuthority pubkey
      - [82..]   optional  : Token-2022 TLV extensions (TransferFee, PermanentDelegate, etc.)
    """
    raw = base64.b64decode(raw_data_b64)
    if len(raw) < 82:
        raise ValueError(f"Account data too short for SPL Mint ({len(raw)} < 82 bytes)")

    mint_opt = struct.unpack_from("<I", raw, 0)[0]
    mint_auth_bytes = raw[4:36]
    supply_atomic = struct.unpack_from("<Q", raw, 36)[0]
    decimals = raw[44]
    is_initialized = bool(raw[45])
    freeze_opt = struct.unpack_from("<I", raw, 46)[0]
    freeze_auth_bytes = raw[50:82]

    if mint_opt not in (0, 1) or freeze_opt not in (0, 1):
        raise ValueError("Malformed SPL Mint COption tag")

    has_mint_authority = mint_opt == 1
    has_freeze_authority = freeze_opt == 1
    has_token2022_extensions = owner_program == SPL_TOKEN_2022_PROGRAM_ID and len(raw) > 82

    return {
        "owner_program": owner_program,
        "is_token_2022": owner_program == SPL_TOKEN_2022_PROGRAM_ID,
        "has_token2022_extensions": has_token2022_extensions,
        "account_byte_len": len(raw),
        "is_initialized": is_initialized,
        "decimals": int(decimals),
        "supply_atomic": str(supply_atomic),
        "mint_authority_active": has_mint_authority,
        "mint_authority": b58encode(mint_auth_bytes) if has_mint_authority else None,
        "freeze_authority_active": has_freeze_authority,
        "freeze_authority": b58encode(freeze_auth_bytes) if has_freeze_authority else None,
    }


def encode_compact_u16(n: int) -> bytes:
    """Solana short_vec / compact-u16 variable-length integer encoding."""
    if not (0 <= n <= 0xFFFF):
        raise ValueError("compact-u16 out of range")
    out = bytearray()
    rem = n
    while True:
        elem = rem & 0x7F
        rem >>= 7
        if rem == 0:
            out.append(elem)
            break
        out.append(elem | 0x80)
    return bytes(out)


def build_unsigned_memo_blink_transaction(
    *,
    fee_payer_pubkey: str,
    recent_blockhash: str,
    memo_text: str,
) -> str:
    """
    Build a 100% standards-compliant unsigned Solana Legacy Transaction containing a single
    `SPL Memo v2` instruction (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) so any Solana
    Blink client or browser wallet (Phantom, Solflare, Backpack, Dialect) can deserialize,
    display, sign, and broadcast an immutable on-chain Safety Check Attestation at near-zero fee
    (5,000 lamports = 0.000005 SOL) with ZERO token transfer risk to the user!
    """
    payer_bytes = b58decode_32(fee_payer_pubkey)
    memo_prog_bytes = b58decode_32(SPL_MEMO_PROGRAM_ID)
    blockhash_bytes = b58decode_32(recent_blockhash)
    if payer_bytes == memo_prog_bytes:
        raise ValueError("Fee payer cannot be the SPL Memo program itself")

    memo_bytes = memo_text.encode("utf-8")
    if len(memo_bytes) > 566:
        raise ValueError("Memo payload exceeds safe single-transaction MTU (566 bytes)")

    # Message Header (3 bytes):
    #   numRequiredSignatures = 1 (fee_payer)
    #   numReadonlySignedAccounts = 0
    #   numReadonlyUnsignedAccounts = 1 (MemoSq4g...)
    header = bytes([1, 0, 1])

    # Account keys: [0] fee_payer (writable, signer), [1] SPL Memo Program (readonly, unsigned)
    accounts_section = encode_compact_u16(2) + payer_bytes + memo_prog_bytes

    # Single CompiledInstruction:
    #   programIdIndex = 1 (SPL Memo Program)
    #   accounts = [0] (signer index 0 attached to Memo v2 so the attestation is cryptographically bound to user)
    #   data = UTF-8 memo bytes
    ix = (
        bytes([1])
        + encode_compact_u16(1)
        + bytes([0])
        + encode_compact_u16(len(memo_bytes))
        + memo_bytes
    )
    instructions_section = encode_compact_u16(1) + ix

    message = header + accounts_section + blockhash_bytes + instructions_section

    # Unsigned Transaction wire format:
    #   compact-u16(1 signature slot) + 64 zero bytes (placeholder for fee_payer's Ed25519 signature) + message
    tx_wire = encode_compact_u16(1) + (b"\x00" * 64) + message
    return base64.b64encode(tx_wire).decode("ascii")


def compute_passport_digest(payload_canonical_json: str) -> str:
    """Compute SHA-256 fingerprint of the deterministic safety passport."""
    return hashlib.sha256(payload_canonical_json.encode("utf-8")).hexdigest()
