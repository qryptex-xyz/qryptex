# Qryptex

Qryptex lets one wallet send a private note to another wallet on Robinhood Chain. Today, reaching the owner of an address (about a wrong transfer, an OTC deal, a question) means finding them on some chat app that has nothing to do with the wallet, and anything written in plain form on a blockchain can be read by everyone, forever. With Qryptex the receiver publishes a public key once; the sender's browser seals the note to that key with ML-KEM-768 and X25519 together, and only the receiver's browser can open it.

Encrypted notes between wallets with ML-KEM and X25519. Ciphertext lives on chain; only the receiver can open it.

## Read this before anything else

This repository, https://github.com/qryptex-xyz/qryptex, holds the code behind https://qryptex.xyz. It is published in stages: this is release 1, and each later release adds code that already runs on the site until the repository holds all of it.

- **In this repository now.** The two contracts (`QryptexKeys`, `QryptexInbox`) with their Foundry unit, fuzz, invariant and fork tests; the browser crypto module the contract fixtures are made with (ML-KEM-768 + X25519 seal and open, NIST ACVP vectors, passphrase-locked key store and backups); the reason-bit table checked against the contracts; and `verify-deployment` with the compiled bytecode it compares against.
- **On the live site, not in this repository yet.** The website itself: pages, API routes, the wallet connection and the interface around the crypto module.
- **What the site runs today.** Key generation in the browser (ML-KEM-768 + X25519), passphrase-locked key storage with backup export and import, publishing, rotating and retiring a key, sealed one-to-one text notes, an inbox that opens notes in the browser, on-chain receipts (`ack`), blocking a sender, and three pages that need no wallet: `/lookup`, `/message/[id]` and `/encrypt`.
- **Where the cryptography runs.** In the visitor's browser only. The site's server relays chain reads; it never receives a private key, a passphrase or the text of a note. The contracts check sizes, key versions and block lists; they never decrypt anything.
- **What is public.** Sender, receiver, time, block, key version, size (text padded to 64-byte steps) and a digest of every note. The text is not. The site says this directly above the send button.
- **Contracts.** `QryptexKeys` and `QryptexInbox` are deployed on Robinhood Chain (8 Dec 2026, blocks 133,201,939 and 133,202,014), source verified on Blockscout and Sourcify, and `verify-deployment` prints MATCH for both against this repository's build. They are tested with unit, fuzz, invariant and fork tests.
- **Planned, not built.** Attachments and replies (Stage 2); notes to many receivers and a key directory (Stage 3). Nothing in this repository claims that a note can never be read by anyone in the future, and nothing promises any value for $QRTX.

## Layout

| Path | What it is |
|---|---|
| `contracts/` | Solidity sources (`src/`) and Foundry tests (`test/`, with key fixtures in `test/fixtures/`). |
| `src/lib/crypto/` | The browser crypto module: hybrid seal and open, key store (Argon2id + AES-256-GCM, IndexedDB), backups, NIST ACVP vectors and tests. |
| `src/lib/qx/reasons.ts` | The reason bits each contract write can refuse with, and a test that keeps them equal to the contracts. |
| `src/lib/contracts/artifacts.json` | Compiled bytecode and ABI that `verify-deployment` compares against. |
| `scripts/` | `verify-deployment`, the contract artifact builder and the forge fixture generator. |

## Run the tests

Node.js 20 or newer.

```
npm install
npm run typecheck
npm test
```

Contracts use [Foundry](https://book.getfoundry.sh/):

```
cd contracts
bash setup.sh
forge test
```

The fork tests need a Robinhood Chain RPC: `forge test --fork-url https://rpc.mainnet.chain.robinhood.com --evm-version cancun`.

### What was checked for this snapshot

8 December 2026 (UTC), Node.js 25.8.2, forge 1.5.1, solc 0.8.28, on this release's 36 files only, after a fresh `npm ci`:

- `npm run typecheck`: exit 0.
- `npm test`: 31 pass, 0 fail (ML-KEM-768 against NIST ACVP vectors, hybrid seal and open including a wrong ML-KEM secret and a wrong X25519 secret each failing, key store and backup import, reason-bit parity with the contracts, verify-deployment rules).
- `forge test`: 34 passed (QryptexKeys 14, QryptexInbox 13, invariants 4, fork suite 3). Without `--fork-url` the three fork tests log "skipped" and return, so they prove nothing about Robinhood Chain on their own.
- Not run for this release: the fork suite against a Robinhood Chain RPC. On Robinhood Chain mainnet (8 Dec 2026), `verify-deployment` against the deployed addresses printed MATCH for both contracts.

## Look at the site

The site code lands in a later release of this repository. Until then the running site is https://qryptex.xyz.

## Contracts

| Contract | Address | Explorer |
|---|---|---|
| `QryptexKeys` | `0x70dd7ac415ecee6fa40ffff98814bc0fe94eff08` | [Blockscout](https://robinhoodchain.blockscout.com/address/0x70dd7ac415ecee6fa40ffff98814bc0fe94eff08?tab=contract) |
| `QryptexInbox` | `0xabea521455264b1a70a0553a90049e6cfc4aa85c` | [Blockscout](https://robinhoodchain.blockscout.com/address/0xabea521455264b1a70a0553a90049e6cfc4aa85c?tab=contract) |

`QryptexKeys` stores one 1,216-byte public key bundle per wallet and version (ML-KEM-768 encapsulation key followed by an X25519 key), each written once as contract bytecode so a lookup is a single call. It repeats the FIPS 203 modulus check on the ML-KEM key and refuses an all-zero X25519 key. Rotation adds a version; older versions stay readable so older notes still open. `QryptexInbox` takes the `QryptexKeys` address in its constructor; `send` checks the receiver's current key version, sizes and block list, stores sender, receiver, time, size, version and a keccak256 digest, and emits the two ciphertext parts in a `NoteSent` log. `ack` lets only the receiver confirm a note once. Every write has a `check…` view that returns the same reason bits it would revert with. Neither contract has an owner, an admin, an upgrade path or a fee, and neither accepts ETH.

## Verify a deployment

```
npm run verify-deployment -- --keys 0x70dd7ac415ecee6fa40ffff98814bc0fe94eff08 --keys-tx 0x7f4ece521e4620e7a32090ead60364ccc9492547fb89868213d503ca9cbec7f6 --inbox 0xabea521455264b1a70a0553a90049e6cfc4aa85c --inbox-tx 0x84dd814c1da0941f93d657af44b8a5ed88ae1b1f523d529073552cb489628da8
```

The script compares the bytecode on Robinhood Chain with the build in this repository (filling `QryptexInbox`'s immutable with the `QryptexKeys` address), checks both creation transactions and calls a few views, then prints MATCH or the first difference. `VERIFY_RPC_URL` overrides the RPC.

## Add the network to your wallet

| Field | Value |
|---|---|
| Network | Robinhood Chain |
| Chain ID | 4663 |
| Currency | ETH |
| RPC | https://rpc.mainnet.chain.robinhood.com |
| Explorer | https://robinhoodchain.blockscout.com |

The site offers to add it when you connect.

## Data sources and limits

- `verify-deployment` reads Robinhood Chain over JSON-RPC (the public endpoint unless `VERIFY_RPC_URL` is set). Nothing else in this release reads a network.
- Keys made with the crypto module live in one browser's IndexedDB. Clearing site data without a backup loses them, and nobody can recover them.
- The site's data sources and caches are described here once the site code is in the repository.

## Token

$QRTX is the Qryptex token on Robinhood Chain. Contract address on Robinhood Chain: `0x13f3518d2ebf8438d82ce6de3ad9cdb892bc05f2` (the only one; check it on https://qryptex.xyz/token). It has no promised value. Token features are a concept: once attachments and notes to many receivers exist, those heavier actions could be paid in $QRTX; one-to-one text notes stay free apart from gas.

## Deploy your own

The site code lands in a later release, so this release covers the contracts only: deploy `QryptexKeys` (no constructor arguments), then `QryptexInbox` with the `QryptexKeys` address, and run `npm run verify-deployment` against both addresses and creation transactions.

## Contributing

Fork the repository, branch from `main`, and run `npm run typecheck`, `npm test`, and `bash setup.sh && forge test` in `contracts/` before opening a pull request. For a bug, open an issue with the expected and actual behavior and minimal steps. Keep private keys, seed phrases, passphrases and environment values out of issues.

## Security

Please do not open a public issue for a suspected vulnerability. Use GitHub private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. The contracts, the browser crypto module (`src/lib/crypto/`), the API routes and transaction building are in scope; wallets, RPC providers, explorers and launchpads are not. There is no bug bounty.

## Notices and license

This project's original code is released under the [MIT License](LICENSE). NIST ACVP test vectors in `src/lib/crypto/acvp/` are public material from the U.S. National Institute of Standards and Technology, the source of the ML-KEM standard. The Qryptex name, logo and artwork belong to the project and are not licensed for reuse as a brand.
