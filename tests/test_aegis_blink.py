"""Unit, binary codec, Solana Actions (`sRFC 31`), and zero-secret-leak test suite for Aegis Blink."""

from __future__ import annotations

import base64
from pathlib import Path
import struct

from fastapi.testclient import TestClient
import pytest

from aegis_blink.app import SOLANA_MAINNET_CAIP2, app, service
from aegis_blink.solana_codec import (
    SPL_MEMO_PROGRAM_ID,
    SPL_TOKEN_PROGRAM_ID,
    b58decode_32,
    b58encode,
    build_unsigned_memo_blink_transaction,
    decode_spl_mint_account,
    encode_compact_u16,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _craft_spl_mint_b64(
    *,
    mint_opt: int,
    mint_auth_bytes: bytes,
    supply: int,
    decimals: int,
    is_init: int,
    freeze_opt: int,
    freeze_auth_bytes: bytes,
) -> str:
    buf = struct.pack(
        "<I32sQBB",
        mint_opt,
        mint_auth_bytes,
        supply,
        decimals,
        is_init,
    ) + struct.pack("<I32s", freeze_opt, freeze_auth_bytes)
    assert len(buf) == 82
    return base64.b64encode(buf).decode("ascii")


def test_base58_roundtrip_and_strict_32_byte_check() -> None:
    raw = bytes(range(32))
    encoded = b58encode(raw)
    assert b58decode_32(encoded) == raw

    leading_zero_key = (b"\x00\x00" + bytes(range(30)))
    enc_zero = b58encode(leading_zero_key)
    assert enc_zero.startswith("11")
    assert b58decode_32(enc_zero) == leading_zero_key

    with pytest.raises(ValueError):
        b58decode_32("not-a-valid-base58-0OIl")


def test_spl_mint_82_byte_binary_decoder_safe_vs_honeypot() -> None:
    zero32 = b"\x00" * 32
    creator32 = b"\x11" * 32

    # Case 1: Safe renounced token (mint_opt=0, freeze_opt=0)
    safe_b64 = _craft_spl_mint_b64(
        mint_opt=0,
        mint_auth_bytes=zero32,
        supply=1_000_000_000_000000,
        decimals=6,
        is_init=1,
        freeze_opt=0,
        freeze_auth_bytes=zero32,
    )
    safe_dec = decode_spl_mint_account(safe_b64, SPL_TOKEN_PROGRAM_ID)
    assert safe_dec["mint_authority_active"] is False
    assert safe_dec["freeze_authority_active"] is False
    assert safe_dec["decimals"] == 6
    assert safe_dec["is_initialized"] is True

    # Case 2: Honeypot token (mint_opt=1, freeze_opt=1)
    trap_b64 = _craft_spl_mint_b64(
        mint_opt=1,
        mint_auth_bytes=creator32,
        supply=999_000_000_000000000,
        decimals=9,
        is_init=1,
        freeze_opt=1,
        freeze_auth_bytes=creator32,
    )
    trap_dec = decode_spl_mint_account(trap_b64, SPL_TOKEN_PROGRAM_ID)
    assert trap_dec["mint_authority_active"] is True
    assert trap_dec["freeze_authority_active"] is True
    assert trap_dec["freeze_authority"] == b58encode(creator32)


def test_five_pillar_consumer_scoring_green_vs_red_honeypot() -> None:
    # Green healthy community token
    green_res = service.score_safety_passport(
        mint="JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN",
        fallback_symbol="JUP",
        fallback_name="Jupiter",
        resolved_via="curated_preset",
        mint_state={
            "solana_slot": 310_000_000,
            "owner_program": SPL_TOKEN_PROGRAM_ID,
            "is_token_2022": False,
            "has_token2022_extensions": False,
            "decimals": 6,
            "mint_authority_active": False,
            "freeze_authority_active": False,
        },
        tok_doc={
            "data": {
                "attributes": {
                    "symbol": "JUP",
                    "name": "Jupiter",
                    "price_usd": "0.9425",
                    "fdv_usd": "9425000000",
                    "total_reserve_in_usd": "18450000.50",
                    "volume_usd": {"h24": "142000000.25"},
                }
            }
        },
        info_doc={"data": {"attributes": {"gt_score": "94.2", "holders": {"count": 850000}}}},
        holders_doc={
            "data": {
                "attributes": {
                    "holders": [{"percentage": "4.2"}, {"percentage": "3.1"}, {"percentage": "2.5"}]
                }
            }
        },
        trades_doc={
            "data": [
                {"attributes": {"kind": "buy", "tx_from_address": "W1"}},
                {"attributes": {"kind": "sell", "tx_from_address": "W2"}},
                {"attributes": {"kind": "buy", "tx_from_address": "W3"}},
                {"attributes": {"kind": "sell", "tx_from_address": "W4"}},
                {"attributes": {"kind": "buy", "tx_from_address": "W5"}},
            ]
        },
    )
    assert green_res["traffic_light"] == "GREEN"
    assert green_res["safety_score"] >= 90
    assert len(green_res["proof"]["passport_sha256"]) == 64

    # Red honeypot token (freeze_authority ON + 0 sells + thin $2,500 pool)
    red_res = service.score_safety_passport(
        mint="DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
        fallback_symbol="TRAP",
        fallback_name="RugTrap",
        resolved_via="direct_solana_mint",
        mint_state={
            "solana_slot": 310_000_001,
            "owner_program": SPL_TOKEN_PROGRAM_ID,
            "is_token_2022": False,
            "has_token2022_extensions": False,
            "decimals": 9,
            "mint_authority_active": True,
            "freeze_authority_active": True,
        },
        tok_doc={
            "data": {
                "attributes": {
                    "symbol": "TRAP",
                    "name": "RugTrap",
                    "price_usd": "0.0012",
                    "fdv_usd": "12000000",
                    "total_reserve_in_usd": "2500.00",
                    "volume_usd": {"h24": "18000.00"},
                }
            }
        },
        info_doc={"data": {"attributes": {"gt_score": "18.0"}}},
        holders_doc={"data": {"attributes": {"holders": [{"percentage": "84.5"}]}}},
        trades_doc={
            "data": [
                {"attributes": {"kind": "buy", "tx_from_address": f"B{i}"}}
                for i in range(6)
            ]
        },
    )
    assert red_res["traffic_light"] == "RED"
    assert red_res["safety_score"] == 0
    assert "STOP & READ" in red_res["beginner_summary"]


def test_unsigned_spl_memo_blink_transaction_wire_format() -> None:
    payer = b58encode(b"\x22" * 32)
    blockhash = b58encode(b"\x33" * 32)
    memo = "AEGIS-BLINK/v1|JUP|GREEN:98/100|sha256:abcdef0123456789"

    tx_b64 = build_unsigned_memo_blink_transaction(
        fee_payer_pubkey=payer,
        recent_blockhash=blockhash,
        memo_text=memo,
    )
    wire = base64.b64decode(tx_b64)

    # 1 signature slot (compact-u16 = 0x01) + 64 zero bytes
    assert wire[0] == 1
    assert wire[1:65] == b"\x00" * 64

    msg = wire[65:]
    # Header: 1 signer, 0 readonly signed, 1 readonly unsigned
    assert msg[:3] == bytes([1, 0, 1])
    # 2 accounts: payer + MemoSq4g...
    assert msg[3] == 2
    assert msg[4:36] == b"\x22" * 32
    assert msg[36:68] == b58decode_32(SPL_MEMO_PROGRAM_ID)
    # 32-byte recent blockhash
    assert msg[68:100] == b"\x33" * 32
    # 1 instruction ending with exact UTF-8 memo payload
    assert memo.encode("utf-8") in msg[100:]
    assert encode_compact_u16(200) == bytes([0xC8, 0x01])


def test_solana_actions_srfc31_manifest_cors_and_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(app)

    # 1. Root `/actions.json` + CORS headers
    r_man = client.get("/actions.json")
    assert r_man.status_code == 200
    assert r_man.headers["access-control-allow-origin"] == "*"
    assert r_man.headers["x-action-version"] == "2.2"
    assert r_man.headers["x-blockchain-ids"] == SOLANA_MAINNET_CAIP2
    assert "X-Action-Version" in r_man.headers["access-control-expose-headers"]
    rules = r_man.json()["rules"]
    assert any(rule["pathPattern"] == "/check/*" for rule in rules)

    # 2. Preflight OPTIONS
    r_opt = client.options("/api/actions/check")
    assert r_opt.status_code == 200
    assert r_opt.headers["access-control-allow-origin"] == "*"

    # 3. Mock `evaluate_token_safety` & `fetch_solana_mint_and_blockhash` so tests run 100% offline
    fake_passport = service.score_safety_passport(
        mint="JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN",
        fallback_symbol="JUP",
        fallback_name="Jupiter",
        resolved_via="curated_preset",
        mint_state={
            "solana_slot": 310_123_456,
            "owner_program": SPL_TOKEN_PROGRAM_ID,
            "decimals": 6,
            "mint_authority_active": False,
            "freeze_authority_active": False,
        },
        tok_doc={
            "data": {
                "attributes": {
                    "symbol": "JUP",
                    "name": "Jupiter",
                    "price_usd": "0.95",
                    "fdv_usd": "9500000000",
                    "total_reserve_in_usd": "15000000",
                    "volume_usd": {"h24": "95000000"},
                }
            }
        },
        info_doc={},
        holders_doc={},
        trades_doc={},
    )

    async def _fake_eval(q: str):
        _ = q
        return fake_passport

    async def _fake_mint_bh(http_client, mint_addr: str, need_blockhash: bool = False):
        _ = (http_client, mint_addr, need_blockhash)
        return fake_passport["solana_onchain_state"], b58encode(b"\x44" * 32)

    monkeypatch.setattr(service, "evaluate_token_safety", _fake_eval)
    monkeypatch.setattr(service, "fetch_solana_mint_and_blockhash", _fake_mint_bh)

    # Action GET
    r_get = client.get("/api/actions/check?token=JUP")
    assert r_get.status_code == 200
    body_get = r_get.json()
    assert body_get["type"] == "action"
    assert "$JUP" in body_get["title"]
    assert "CoinGecko API" in body_get["description"]
    assert body_get["icon"].endswith(".svg")

    # SVG Blink Card
    r_svg = client.get("/api/actions/card/JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN.svg")
    assert r_svg.status_code == 200
    assert "image/svg+xml" in r_svg.headers["content-type"]
    assert "Powered by CoinGecko API" in r_svg.text

    # Action POST
    caller = b58encode(b"\x55" * 32)
    r_post = client.post("/api/actions/check?token=JUP", json={"account": caller})
    assert r_post.status_code == 200
    body_post = r_post.json()
    assert body_post["type"] == "transaction"
    assert len(base64.b64decode(body_post["transaction"])) > 100


def test_zero_hardcoded_api_keys_in_repository() -> None:
    secret_prefix = "CG" + "-"
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file() or any(p in path.parts for p in (".git", ".venv", "__pycache__", ".pytest_cache")):
            continue
        if path.suffix in (".png", ".jpg", ".webp"):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert secret_prefix not in text, f"Leaked CoinGecko API key prefix found in {path}!"
