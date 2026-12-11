# Secret-search pipeline (free, unauthenticated where possible)

Everything is one file: `tools/hunt.py`. Four modes, same output format.

```powershell
python -m pip install bip_utils          # once
$env:GITHUB_TOKEN = "ghp_..."            # only needed for gh / repos modes
```

## Modes

```powershell
python tools\hunt.py gist  40 "xprv" "zprv" "yprv" "private key" "wallet seed"
python tools\hunt.py gh    "xprv9s21" 3 60
python tools\hunt.py repos 100 400
python tools\hunt.py sg    "xprv[1-9A-HJ-NP-Za-km-z]{60,}" "file:env"
```

| mode | auth | corpus |
|---|---|---|
| `gist` | none | public gists (`gist.github.com/search`, HTML) |
| `gh` | token | GitHub code search: everything the token can read, private included |
| `repos` | token | your repos walked by `git/trees`, no index dependency |
| `sg` | none | Sourcegraph public index (filters go **outside** the `/.../` slashes) |

Output, tab separated:

```
label                          keyprefix   purpose  address                             balance
repo/path@sha                  xprv9s21Z   84       bc1q...                             0
# FUNDED 1 x https://github.com/repo/blob/<sha>/path      <- stderr
```

`-a` also prints zero balances. `balance < 0` = lookup failed. `purpose` `trunc` = the key
is abbreviated in the source (`xprv9s21...`), unparseable, not a finding.

## Rules

1. Only `balance > 0` is a finding. Everything else is a dead candidate.
2. A finding with `tx_count`-visible spends after the last commit is drained = dead row,
   and the spend tx is the evidence. Say so, don't re-rank it.
3. Derivation is `m/84'/0'/0'/0/0`, `m/49'/0'/0'/0/0`, `m/44'/0'/0'/0/0`, plus WIF. Verified
   against the official BIP-84/49/44 vectors and the well-known WIF-1 address. `zprv`/`yprv`
   are re-encoded to `xprv` first (SLIP-132, same payload).
4. Line-wrapped keys get rejoined before parsing. Keys ending in a literal `...` cannot be.
5. Pace: `gh` is 10 requests/minute and `hunt.py` sleeps 6.5 s. Sourcegraph 403s if you
   burst it — one query per 15–20 s. Do not parallelise either.

## Scope: third-party, not "repos you control"

Codex tends to answer family 4 as an audit of the user's own repositories. It is not.
The corpus is strangers' public repos and gists; the only question per hit is "is a key
committed and is the address still funded". The deliverable per row is a **query**, and
the tool does the identifying and ranking — not an agent reasoner.

## Limits

- No account sees private repos; that is what the token is for. Private read was proven by
  planting a key in a private repo and recovering the exact BIP-84 vector address
  `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`.
- Fresh repos take minutes–hours to enter the code-search index (`user:` returns 0 until
  then). `repos` mode does not wait for it.
- Code search caps at 1000 results per query; split by prefix/filename when saturated.
- Sourcegraph does not index gists at all; `gist` mode is the only free path.
- A funded hit is only yours if nobody swept it. Treat every row as contended.

## Verified green runs (2026-12-11)

- `gist 40` across 8 queries → 4 files with keys → 0 funded.
- private repo plant → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`, exact.
- `repos` on the test repo → 2 files, 0 funded.
