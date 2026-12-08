# 🛡️ Aegis Blink — 1-Click Solana Token Safety Check & Shareable Blinks (`v1.0.0`)

**Plain-English Solana Token Safety Check, 2-Token Comparator & Shareable Solana Blinks (`sRFC 31`) for Everyday Users**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-10b981.svg)](./LICENSE)
[![Data: Powered by CoinGecko API](https://img.shields.io/badge/Data-Powered_by_CoinGecko_API-8dc63f)](https://www.coingecko.com/en/api)
[![Network: Solana Mainnet-Beta + Blinks](https://img.shields.io/badge/Solana-Actions_%26_Blinks_sRFC_31-9945ff)](https://solana.com)

> **Superteam Earn × CoinGecko `Long Tail` Hackathon (`Consumer Apps` Track):**
> `100%` of this standalone repository (`aegis-blink-solana`) was designed and built **from scratch starting December 8, 2026** (within the Dec 1 – Dec 15, 2026 build window) under the **Apache-2.0** license specifically for the **Consumer Apps** lens: *"could someone new to crypto use it without help?"* Market & on-chain pool data are **[Powered by CoinGecko API](https://www.coingecko.com/en/api)**.
>
> - **🌐 Live Consumer Web App (`pro_analyst` active):** https://aegis-blink-solana-952479300704.europe-west1.run.app
> - **🎬 1-Minute Live Mainnet Demo Video:** https://youtu.be/r0DK-80VePo
> - **⚡ Live Solana Actions Manifest (`sRFC 31`):** https://aegis-blink-solana-952479300704.europe-west1.run.app/actions.json
> - **🔗 Example Shareable Solana Blink:** https://aegis-blink-solana-952479300704.europe-west1.run.app/check/BONK

---

## 📸 Live Production Screenshots (Solana Mainnet + CoinGecko Analyst Pro)

### 1. 1-Click Beginner Safety Passport (`100/100 GREEN`, 5 Plain-English Questions & Shareable Solana Blink Card)
![Aegis Blink 1-Click Safety Passport](./docs/aegis-single-passport.png)

### 2. Side-by-Side 2-Token Comparator ("Compare Before You Swap")
![Aegis Blink 2-Token Comparator](./docs/aegis-compare-tokens.png)

### 3. On-Chain Solana Slot, Binary SPL Mint Flags, SHA-256 Digest & Shareable Blink URL
![Aegis Blink On-Chain Proof & Shareable Blink](./docs/aegis-blink-proof.png)

---

## 🎯 Why Aegis Blink? (Solving the Newcomer Rugpull & Honeypot Gap)

When someone new to crypto hears about a trending Solana token on X, Telegram, or a group chat, existing block explorers and DEX terminals overwhelm them with raw hex addresses, pool curves, and SPL layouts:
1. **Hidden Wallet-Freeze Honeypots:** Many scam tokens leave Solana's binary `freezeAuthority` enabled so newcomers can buy, see green candles, and then have their token account frozen so they can never sell.
2. **Infinite Mint Dilution & Thin Exit Pools:** A token can advertise a `$10M` Fully Diluted Valuation (`FDV`) while holding less than `$3,000` in actual DEX exit cash.
3. **Zero Jargon, One Click, Shareable Anywhere:** With **Aegis Blink**, anyone can type a plain name or ticker (`BONK`, `JUP`, `USDC`, or any long-tail mint address) — **without even connecting a wallet** — and get an instant **Green / Amber / Red traffic light**, **5 plain-English answers**, **beginner max-swap guidance** (`< 2%` price impact), a **2-token side-by-side comparator**, and a **shareable Solana Blink (`/check/<mint>`)** that renders an interactive safety card in X/Dialect/Phantom and lets users stamp the SHA-256 safety proof on-chain via `SPL Memo v2`!

---

## How Coingecko API is used

CoinGecko API drives all market discovery, DEX exit-liquidity checks, holder distribution, and live trading-pulse analysis on the backend ([`aegis_blink/safety_engine.py`](./aegis_blink/safety_engine.py)) — with `x-cg-pro-api-key` strictly proxied server-side so no secret ever touches browser code:

1. **Token Discovery & Name-to-Solana-Mint Resolution:**
   - **`GET /search`** + **`GET /coins/{id}`** (`platforms.solana`) and **`GET /onchain/search/pools?network=solana`**: Allows complete beginners to type a human word (`Jupiter`, `$BONK`, `dogwifhat`) instead of memorizing 44-character Base58 addresses.
2. **Live Trending Solana Radar:**
   - **`GET /onchain/networks/solana/trending_pools`**: Populates 1-click live trending Solana tokens in the UI chip bar so users can test real market movers immediately.
3. **4-Endpoint On-Chain Safety Deep Scan (`Analyst Pro` `pro-api.coingecko.com/api/v3`, with automatic fallback to `api.coingecko.com/api/v3`):**
   - **`GET /onchain/networks/solana/tokens/{mint}?include=top_pools`**: Measures real aggregated USD exit liquidity across active Solana DEX pools, 24h volume, FDV, and calculates exact beginner max-swap size (`1%` of pool depth).
   - **`GET /onchain/networks/solana/tokens/{mint}/info`**: Extracts token imagery, holder count, and GeckoTerminal trust score (`gt_score`).
   - **`GET /onchain/networks/solana/tokens/{mint}/top_holders?holders=10`**: Computes exact rational (`fractions.Fraction`, `parse_float=str`) Top-10 whale concentration (`%`).
   - **`GET /onchain/networks/solana/tokens/{mint}/trades`**: Audits recent buys vs. sells and distinct maker wallets to catch **0-sell honeypots** and **1-wallet wash trading**.
4. **Official Attribution & Score Disclosure:**
   Every web screen, dynamic SVG Blink card, and Solana Action description prominently displays **`Data Powered by CoinGecko API`** linking to `https://www.coingecko.com/en/api` and clearly discloses that the Aegis 0–100 Safety Score and 3-light verdict are independent deterministic calculations by Aegis Blink.

---

## How Solana is used

Solana Mainnet-Beta is integrated at the binary account level, browser wallet layer, and **Solana Actions & Blinks (`sRFC 31`)** protocol ([`aegis_blink/solana_codec.py`](./aegis_blink/solana_codec.py) & [`aegis_blink/app.py`](./aegis_blink/app.py)):

1. **Binary 82-Byte `SPL Mint` & `Token-2022` Account Decoder (`getAccountInfo`):**
   Queries live Solana Mainnet-Beta JSON-RPC (`confirmed` commitment) and decodes the raw 82-byte C-struct of the Mint account (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA` and `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`) to verify `mintAuthorityOption`, `freezeAuthorityOption`, `decimals`, `supply`, and `Token-2022` extension presence — closing the exact Solana honeypot gap noted in the CoinGecko Builder Kit (`no_honeypot` megafilter is unsupported on Solana).
2. **Full Solana Actions & Blinks (`sRFC 31`) Server (`/actions.json` + `/api/actions/check`):**
   - Serves root [`/actions.json`](./aegis_blink/app.py) mapping `/check/*` to `/api/actions/check?token=*` with full `ACTIONS_CORS_HEADERS` (`X-Action-Version: 2.2`, `X-Blockchain-Ids: solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`).
   - Dynamically generates a **600×600 Traffic-Light SVG Safety Card** (`/api/actions/card/{mint}.svg`) rendered directly inside Blink clients (Dialect, Phantom, Backpack, X).
   - Supports parameterized Blink search (`Check & Stamp Any Token`) right inside the Blink card!
3. **Zero-Risk On-Chain Safety Attestation (`SPL Memo v2` Transaction Builder):**
   `POST /api/actions/check` fetches a fresh Solana `getLatestBlockhash` and serializes a pure-stdlib unsigned Legacy Transaction invoking **`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`** (`AEGIS-BLINK/v1|<SYMBOL>|<MINT>|<LIGHT>:<SCORE>/100|slot:<SLOT>|sha256:<HASH>`), allowing users to stamp an immutable audit trail on Solana with zero token-transfer risk.

---

## 🏗️ Architecture

```
+-----------------------------+     +------------------------------------+
|   CoinGecko Analyst Pro v3  |     |     Solana Mainnet-Beta JSON-RPC   |
| /search, /trending_pools    |     | getAccountInfo (82B SPL Mint/T22)  |
| /onchain/.../tokens, /info  |     | getLatestBlockhash (for Blinks)    |
| /top_holders, /trades       |     +-----------------+------------------+
+--------------+--------------+                       |
               |  Server-Side Proxy + Exact Fraction  |
               +------------------+-------------------+
                                  v
          +-----------------------------------------------+
          |   Aegis 5-Pillar Consumer Safety Engine       |
          | 1. Freeze Wallet Lock?  2. Infinite Mint?     |
          | 3. DEX Exit Cash?       4. Whale Top-10 %?    |
          | 5. Real 2-Way Buys & Sells? -> GREEN/AMBER/RED|
          +-----------+-----------------------+-----------+
                      |                       |
                      v                       v
     +--------------------------------+  +-------------------------------+
     | Beginner Web App & Comparator  |  | Solana Actions / Blinks API   |
     | 1-Box Search + Max-Swap Guide  |  | /actions.json + Dynamic SVG   |
     | Phantom / Solflare Connect     |  | Unsigned SPL Memo v2 TX Stamp |
     +--------------------------------+  +-------------------------------+
```

---

## 🚀 Quickstart (Run Locally in 30 Seconds)

```bash
# 1. Clone repository & enter directory
git clone https://github.com/David-Porto-Baraldes/aegis-blink-solana.git
cd aegis-blink-solana

# 2. Install lightweight Python dependencies (Python 3.11+)
pip install -r requirements.txt

# 3. Copy `.env.example` (works out-of-the-box on public v3; add CoinGecko Analyst Pro key for top_holders & 500 RPM)
cp .env.example .env
# Optional: export COINGECKO_PRO_API_KEY="your_coingecko_pro_key"

# 4. Run unit, binary SPL Mint, sRFC-31 Blink & secret-scan tests
pytest -v

# 5. Launch Aegis Blink Web App + Solana Actions Server
uvicorn aegis_blink.app:app --reload --port 8080
```

Open **http://localhost:8080** in your browser (or inspect `http://localhost:8080/actions.json` and `http://localhost:8080/api/actions/check?token=JUP`).

---

## 📜 Attribution & License

- **Market & Onchain DEX Data:** [Powered by CoinGecko API](https://www.coingecko.com/en/api)
- **Author:** David Porto Baraldés ([Homo Universalis](https://homouniversalis.ai))
- **License:** Apache License 2.0 ([`LICENSE`](./LICENSE))
