"""
FastAPI Backend + Official Solana Actions & Blinks Specification (`sRFC 31`) for Aegis Blink.

Routes:
  - `GET /`                              : Beginner-first 1-Click Safety Passport Web App
  - `GET /actions.json`                  : Solana Actions discovery manifest (with strict CORS)
  - `GET /api/v1/health`                 : Service & CoinGecko tier health check
  - `GET /api/v1/presets`                : Curated beginner presets + live CoinGecko trending Solana pools
  - `GET /api/v1/check`                  : 1-Click Safety Passport JSON (`?q=BONK` or `?q=<mint>`)
  - `GET /api/v1/compare`                : Side-by-side "Compare Before You Swap" (`?a=BONK&b=JUP`)
  - `GET /api/actions/card/{mint}.svg`   : Dynamic live Traffic-Light SVG Blink Card (renders inside X/Dialect/Phantom!)
  - `GET /api/actions/check`             : Solana Blink `ActionGetResponse` (`?token=BONK`)
  - `POST /api/actions/check`            : Solana Blink `ActionPostResponse` (unsigned SPL Memo v2 attestation TX!)
"""

from __future__ import annotations

import html
import os
from pathlib import Path
from typing import Any
import urllib.parse

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
import httpx
from pydantic import BaseModel

from aegis_blink import __version__
from aegis_blink.safety_engine import PRESET_SOLANA_TOKENS, AegisSafetyService
from aegis_blink.solana_codec import (
    build_unsigned_memo_blink_transaction,
    is_valid_solana_pubkey,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"

# Official Solana Actions / Blinks sRFC-31 CORS & Compatibility Headers
SOLANA_MAINNET_CAIP2 = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
ACTIONS_CORS_HEADERS: dict[str, str] = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET,POST,PUT,OPTIONS",
    "Access-Control-Allow-Headers": (
        "Content-Type, Authorization, Content-Encoding, Accept-Encoding, "
        "X-Requested-With, Accept, Accept-Version"
    ),
    "Access-Control-Expose-Headers": "X-Action-Version, X-Blockchain-Ids",
    "X-Action-Version": "2.2",
    "X-Blockchain-Ids": SOLANA_MAINNET_CAIP2,
}

app = FastAPI(
    title="Aegis Blink — 1-Click Solana Token Safety Check & Blinks",
    version=__version__,
    description="Beginner-friendly Solana token safety check & shareable Solana Blinks powered by CoinGecko API.",
)

service = AegisSafetyService()


class ActionPostBody(BaseModel):
    account: str


def _public_base_url(request: Request) -> str:
    configured = (os.getenv("PUBLIC_BASE_URL") or "").strip().rstrip("/")
    if configured and "localhost" not in configured:
        return configured
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme or "https"
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    return f"{proto}://{host}".rstrip("/")


def _render_blink_card_svg(passport: dict[str, Any]) -> str:
    """Render a crisp 600x600 square SVG Safety Card for Solana Blink wallets & social previews."""
    light = passport.get("traffic_light", "AMBER")
    palette = {
        "GREEN": ("#064e3b", "#10b981", "#d1fae5", "SAFE TO EXPLORE"),
        "AMBER": ("#78350f", "#f59e0b", "#fef3c7", "CAUTION · GO SMALL"),
        "RED": ("#7f1d1d", "#ef4444", "#fee2e2", "HIGH RISK · DANGER"),
    }
    bg_accent, ring_hex, pill_bg, banner_txt = palette.get(light, palette["AMBER"])

    sym = html.escape(str(passport.get("symbol") or "TOKEN")[:12])
    name = html.escape(str(passport.get("name") or sym)[:28])
    score = int(passport.get("safety_score") or 0)
    mkt = passport.get("market_snapshot") or {}
    sol_state = passport.get("solana_onchain_state") or {}

    price_str = html.escape(str(mkt.get("price_usd") or "$0.00"))
    liq_str = html.escape(str(mkt.get("liquidity_usd") or "$0.00"))
    freeze_str = "LOCKED (DANGER)" if sol_state.get("freeze_authority_active") else "DISABLED (SAFE)"
    mint_str = "ACTIVE (DILUTION)" if sol_state.get("mint_authority_active") else "RENOUNCED (SAFE)"
    digest_short = html.escape(str((passport.get("proof") or {}).get("passport_sha256") or "")[:18])

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 600 600" width="600" height="600">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0b1120"/>
      <stop offset="60%" stop-color="#111827"/>
      <stop offset="100%" stop-color="{bg_accent}"/>
    </linearGradient>
  </defs>
  <rect width="600" height="600" rx="32" fill="url(#bg)"/>
  <rect x="20" y="20" width="560" height="560" rx="24" fill="none" stroke="{ring_hex}" stroke-width="3" stroke-opacity="0.65"/>

  <text x="44" y="66" fill="#94a3b8" font-family="system-ui,-apple-system,sans-serif" font-size="18" font-weight="700" letter-spacing="2">AEGIS BLINK · SOLANA SAFETY PASSPORT</text>

  <rect x="44" y="92" width="290" height="40" rx="20" fill="{ring_hex}"/>
  <text x="189" y="118" text-anchor="middle" fill="#0b1120" font-family="system-ui,-apple-system,sans-serif" font-size="16" font-weight="800" letter-spacing="1">{banner_txt}</text>

  <circle cx="486" cy="148" r="62" fill="#0f172a" stroke="{ring_hex}" stroke-width="8"/>
  <text x="486" y="156" text-anchor="middle" fill="#f8fafc" font-family="system-ui,-apple-system,sans-serif" font-size="38" font-weight="900">{score}</text>
  <text x="486" y="180" text-anchor="middle" fill="#94a3b8" font-family="system-ui,-apple-system,sans-serif" font-size="13" font-weight="700">/ 100</text>

  <text x="44" y="186" fill="#f8fafc" font-family="system-ui,-apple-system,sans-serif" font-size="44" font-weight="900">${sym}</text>
  <text x="44" y="220" fill="#cbd5e1" font-family="system-ui,-apple-system,sans-serif" font-size="22" font-weight="500">{name}</text>

  <rect x="44" y="252" width="246" height="92" rx="16" fill="#1e293b" fill-opacity="0.85"/>
  <text x="64" y="284" fill="#94a3b8" font-family="system-ui,-apple-system,sans-serif" font-size="15" font-weight="600">SPOT PRICE</text>
  <text x="64" y="324" fill="#f8fafc" font-family="system-ui,-apple-system,sans-serif" font-size="28" font-weight="800">{price_str}</text>

  <rect x="310" y="252" width="246" height="92" rx="16" fill="#1e293b" fill-opacity="0.85"/>
  <text x="330" y="284" fill="#94a3b8" font-family="system-ui,-apple-system,sans-serif" font-size="15" font-weight="600">DEX EXIT LIQUIDITY</text>
  <text x="330" y="324" fill="{pill_bg}" font-family="system-ui,-apple-system,sans-serif" font-size="28" font-weight="800">{liq_str}</text>

  <rect x="44" y="364" width="512" height="132" rx="16" fill="#0f172a" fill-opacity="0.88" stroke="#334155" stroke-width="1.5"/>
  <text x="66" y="404" fill="#cbd5e1" font-family="system-ui,-apple-system,sans-serif" font-size="18" font-weight="600">Freeze Wallet Authority:</text>
  <text x="534" y="404" text-anchor="end" fill="#f8fafc" font-family="system-ui,-apple-system,sans-serif" font-size="18" font-weight="800">{freeze_str}</text>
  <text x="66" y="442" fill="#cbd5e1" font-family="system-ui,-apple-system,sans-serif" font-size="18" font-weight="600">Infinite Mint Authority:</text>
  <text x="534" y="442" text-anchor="end" fill="#f8fafc" font-family="system-ui,-apple-system,sans-serif" font-size="18" font-weight="800">{mint_str}</text>
  <text x="66" y="476" fill="#64748b" font-family="monospace" font-size="14">SHA-256 Proof: {digest_short}...</text>

  <text x="44" y="544" fill="#8dc63f" font-family="system-ui,-apple-system,sans-serif" font-size="16" font-weight="700">Market &amp; DEX Data Powered by CoinGecko API</text>
  <text x="44" y="566" fill="#64748b" font-family="system-ui,-apple-system,sans-serif" font-size="12">Independent deterministic safety score by Aegis Blink (not financial advice)</text>
</svg>"""


@app.get("/", include_in_schema=False)
async def serve_index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.options("/actions.json", include_in_schema=False)
@app.options("/api/actions/check", include_in_schema=False)
@app.options("/api/actions/card/{mint}.svg", include_in_schema=False)
async def actions_cors_preflight() -> Response:
    return Response(status_code=200, headers=ACTIONS_CORS_HEADERS)


@app.get("/actions.json")
async def get_solana_actions_manifest() -> JSONResponse:
    """Official Solana Actions routing manifest at domain root (`sRFC 31`)."""
    payload = {
        "rules": [
            {"pathPattern": "/check/*", "apiPath": "/api/actions/check?token=*"},
            {"pathPattern": "/api/actions/**", "apiPath": "/api/actions/**"},
        ]
    }
    return JSONResponse(content=payload, headers=ACTIONS_CORS_HEADERS)


@app.get("/check/{token}", include_in_schema=False)
async def serve_shareable_token_page(token: str) -> FileResponse:
    """Human-friendly shareable URL `/check/BONK` that maps to `/api/actions/check?token=BONK` for Blinks!"""
    _ = token
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/v1/health")
async def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "aegis-blink-solana",
        "version": __version__,
        "coingecko_tier": service.cg_tier_label,
        "solana_rpc": service.solana_rpc_url,
        "attribution": "Powered by CoinGecko API (https://www.coingecko.com/en/api)",
    }


@app.get("/api/v1/presets")
async def get_presets_and_trending() -> dict[str, Any]:
    trending = await service.fetch_trending_solana_radar()
    return {
        "presets": list(PRESET_SOLANA_TOKENS.values()),
        "trending_solana": trending,
        "coingecko_tier": service.cg_tier_label,
        "attribution": "Powered by CoinGecko API (https://www.coingecko.com/en/api)",
    }


@app.get("/api/v1/check")
async def api_check_token(q: str = Query(..., min_length=1, max_length=128)) -> dict[str, Any]:
    try:
        return await service.evaluate_token_safety(q)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except httpx.HTTPStatusError as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Upstream market/RPC oracle returned HTTP {exc.response.status_code}.",
        ) from exc


@app.get("/api/v1/compare")
async def api_compare_tokens(
    a: str = Query(..., min_length=1, max_length=128),
    b: str = Query(..., min_length=1, max_length=128),
) -> dict[str, Any]:
    """Side-by-side beginner comparison ('Should I swap Token A or Token B?')."""
    try:
        pass_a = await service.evaluate_token_safety(a)
        pass_b = await service.evaluate_token_safety(b)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    sa, sb = pass_a["safety_score"], pass_b["safety_score"]
    if sa > sb:
        verdict = f"{pass_a['name']} (${pass_a['symbol']}) scores {sa - sb} points safer ({sa}/100 vs {sb}/100)."
    elif sb > sa:
        verdict = f"{pass_b['name']} (${pass_b['symbol']}) scores {sb - sa} points safer ({sb}/100 vs {sa}/100)."
    else:
        verdict = f"Both tokens tie at {sa}/100 on Aegis Safety Checks."

    return {
        "token_a": pass_a,
        "token_b": pass_b,
        "plain_english_comparison": verdict,
        "attribution": "Powered by CoinGecko API (https://www.coingecko.com/en/api)",
    }


@app.get("/api/actions/card/{mint}.svg")
async def get_blink_svg_card(mint: str) -> Response:
    try:
        passport = await service.evaluate_token_safety(mint)
    except Exception:
        passport = {
            "symbol": mint[:8],
            "name": "Solana Token Check",
            "safety_score": 50,
            "traffic_light": "AMBER",
            "market_snapshot": {"price_usd": "N/A", "liquidity_usd": "N/A"},
            "solana_onchain_state": {},
            "proof": {"passport_sha256": "pending"},
        }
    svg = _render_blink_card_svg(passport)
    headers = dict(ACTIONS_CORS_HEADERS)
    headers["Cache-Control"] = "public, max-age=45"
    return Response(content=svg, media_type="image/svg+xml", headers=headers)


@app.get("/api/actions/check")
async def solana_action_get(
    request: Request,
    token: str = Query("BONK", min_length=1, max_length=128),
) -> JSONResponse:
    """
    Official Solana Actions `ActionGetResponse`:
    Unfurls any `/check/{token}` link into an interactive Traffic-Light Safety Blink inside
    Phantom, Backpack, Dialect, or X, with both 1-click On-Chain Attestation and a custom token search box!
    """
    base = _public_base_url(request)
    try:
        passport = await service.evaluate_token_safety(token)
    except ValueError as exc:
        return JSONResponse(
            status_code=400,
            content={"message": str(exc)},
            headers=ACTIONS_CORS_HEADERS,
        )

    mint = passport["mint"]
    sym = passport["symbol"]
    score = passport["safety_score"]
    light = passport["traffic_light"]
    mkt = passport["market_snapshot"]
    icon_emoji = {"GREEN": "🟢", "AMBER": "🟡", "RED": "🔴"}.get(light, "🟡")

    desc = (
        f"{passport['beginner_summary']} "
        f"Price: {mkt['price_usd']} | DEX Pool Cash: {mkt['liquidity_usd']} | "
        f"{passport['beginner_max_swap_guidance']} "
        f"(Data Powered by CoinGecko API; score computed by Aegis Blink)."
    )

    q_mint = urllib.parse.quote(mint)
    payload: dict[str, Any] = {
        "type": "action",
        "icon": f"{base}/api/actions/card/{q_mint}.svg",
        "title": f"{icon_emoji} ${sym} Safety Check: {score}/100 ({passport['badge_label']})",
        "description": desc,
        "label": f"Stamp ${sym} Check On-Chain (Memo)",
        "links": {
            "actions": [
                {
                    "type": "transaction",
                    "label": f"Stamp ${sym} Safety Proof On-Chain",
                    "href": f"{base}/api/actions/check?token={q_mint}",
                },
                {
                    "type": "transaction",
                    "label": "Check & Stamp Any Token",
                    "href": f"{base}/api/actions/check?token={{query}}",
                    "parameters": [
                        {
                            "name": "query",
                            "label": "Enter Solana token ticker (e.g. JUP, WIF) or Mint address",
                            "required": True,
                        }
                    ],
                },
            ]
        },
    }
    return JSONResponse(content=payload, headers=ACTIONS_CORS_HEADERS)


@app.post("/api/actions/check")
async def solana_action_post(
    body: ActionPostBody,
    token: str = Query("BONK", min_length=1, max_length=128),
) -> JSONResponse:
    """
    Official Solana Actions `ActionPostResponse`:
    Builds an unsigned, zero-transfer Solana `SPL Memo v2` transaction recording the SHA-256
    Aegis Safety Passport hash on Solana Mainnet-Beta for the caller's `account` public key.
    """
    if not is_valid_solana_pubkey(body.account):
        return JSONResponse(
            status_code=400,
            content={"message": "Invalid Solana account public key in ActionPostRequest."},
            headers=ACTIONS_CORS_HEADERS,
        )

    try:
        passport = await service.evaluate_token_safety(token)
        async with httpx.AsyncClient() as client:
            _, recent_blockhash = await service.fetch_solana_mint_and_blockhash(
                client, passport["mint"], need_blockhash=True
            )
        if not recent_blockhash:
            raise ValueError("Unable to fetch recent Solana blockhash.")

        memo_str = (
            f"AEGIS-BLINK/v1|{passport['symbol']}|{passport['mint']}|"
            f"{passport['traffic_light']}:{passport['safety_score']}/100|"
            f"slot:{passport['solana_onchain_state']['slot']}|"
            f"sha256:{passport['proof']['passport_sha256'][:32]}"
        )
        tx_b64 = build_unsigned_memo_blink_transaction(
            fee_payer_pubkey=body.account,
            recent_blockhash=recent_blockhash,
            memo_text=memo_str,
        )
    except Exception as exc:
        return JSONResponse(
            status_code=400,
            content={"message": f"Could not build Solana Memo Blink transaction: {exc}"},
            headers=ACTIONS_CORS_HEADERS,
        )

    return JSONResponse(
        content={
            "type": "transaction",
            "transaction": tx_b64,
            "message": (
                f"Aegis Safety Proof for ${passport['symbol']} ({passport['safety_score']}/100 "
                f"{passport['traffic_light']}) ready to stamp via SPL Memo (zero token transfer)."
            ),
        },
        headers=ACTIONS_CORS_HEADERS,
    )
