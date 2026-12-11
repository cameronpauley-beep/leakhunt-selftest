# Codex kickoff

Run in the PowerShell window that launches Codex. Token in env, never in a file.

```powershell
cd C:\Users\Camer\lanes
$env:GITHUB_TOKEN = "ghp_..."
python -m pip install bip_utils
codex
```

First message:

```
Read SEARCH-RECIPE.md first. Family 4 only, tools\hunt.py is the whole pipeline.

Answer this up front: family 4 is NOT an audit of repos we control. The corpus is
strangers' public repos and gists. hunt.py identifies and ranks; you run queries,
apply the rules, and red-team.

Order: gist, then gh, then repos. Pace gh to 6.5s, Sourcegraph to one per 15-20s,
no parallelism. Only balance>0 is a finding; a finding whose coins moved after the
last commit is a drained dead row with the spend tx as evidence. trunc/UNPARSED is
not a finding.

Two distinct queries per row minimum. Then rank, red-team the top row, write its
kill criterion, and run the cheapest falsifier under $20.
```

Sanity check before it starts:

```powershell
python tools\hunt.py gist 8 "xprv"      # must print '# gist ... +N' then rows or a count
```

What good looks like: rows, and `# FUNDED 1 x https://gist.github.com/...` on stderr.
A `0` balance is a dead candidate.

After the run: revoke the token at https://github.com/settings/tokens.
