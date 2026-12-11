# Codex kickoff

Run in the same PowerShell window that launches Codex. Never put the token in a file.

```powershell
cd C:\Users\Camer\lanes
$env:GITHUB_TOKEN = "ghp_...paste..."
codex
```

First message:

```
GITHUB_TOKEN is in the environment. Read SEARCH-RECIPE.md before anything else.
Family 4 only. Order: gists.py, then ghsearch.py, then ghrepos.py.
Pace ghsearch to 6.5s (code_search is 10/min). Two questions per candidate, not one.
Report only files with balance>0, plus the drain tx if the coins moved. Rank, then
red-team the top row and write its kill criterion.
```

Sanity checks before it runs wild:

```powershell
python tools\ghsearch.py "xprv9s21" 1 3     # must print a page line and file rows
python tools\ghrepos.py 100 400             # your repos, index-independent
python tools\gists.py 20 "xprv" "zprv"      # no token needed
```

What "good" looks like: rows like

```
repo/path@sha   xprv9s21ZrQH   84   bc1q...   0
```

A `0` balance is a dead candidate. Only `balance > 0` is a finding. `UNPARSED` means the
key is truncated or not a key (line-wrapped in docs) — that is not a finding either.

After the run: revoke the token at https://github.com/settings/tokens, and delete the
`leakhunt-selftest` repo if it isn't wanted.
