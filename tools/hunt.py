#!/usr/bin/env python3
"""hunt.py - one-file key harvester. GitHub/gist/Sourcegraph -> derive -> balance.

    python hunt.py gist  40 "xprv" "zprv" "private key"     # no token
    python hunt.py gh    "xprv9s21" 3 60                    # needs GITHUB_TOKEN
    python hunt.py repos 100 400                            # your repos, private incl.
    python hunt.py sg    "xprv[1-9A-HJ-NP-Za-km-z]{60,}" "file:env"

Prints rows  label <TAB> keyprefix <TAB> purpose <TAB> address <TAB> balance
and a '# FUNDED url' line for any address with balance > 0. -a also shows zeros.
Requires: pip install bip_utils
"""
import sys, os, re, json, time, base64, hashlib, urllib.request, urllib.parse

UA = {'User-Agent': 'Mozilla/5.0'}
TOK = os.environ.get('GITHUB_TOKEN') or os.environ.get('GH_TOKEN')
H = 2 ** 31
B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
SHOW_ZERO = '-a' in sys.argv
PRINT_KEY = '-k' in sys.argv
GH = {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'}
if TOK:
    GH['Authorization'] = 'Bearer ' + TOK


def get(u, headers=None):
    h = dict(UA); h.update(headers or {})
    return urllib.request.urlopen(urllib.request.Request(u, headers=h), timeout=60).read()


def txt_of(u, headers=None, limit=3_000_000):
    return get(u, headers)[:limit].decode('utf8', 'replace')


def b58d(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return b'\0' * (len(s) - len(s.lstrip('1'))) + raw


def b58e(b):
    n = int.from_bytes(b, 'big'); out = ''
    while n:
        n, r = divmod(n, 58); out = B58[r] + out
    return '1' * (len(b) - len(b.lstrip(b'\0'))) + out


def slip132(k):
    """zprv/yprv -> xprv (identical payload, different version bytes)."""
    if k[:4] not in ('yprv', 'zprv', 'Yprv', 'Zprv'):
        return k
    from bip_utils import Bip32Secp256k1  # noqa
    raw = b58d(k)[:-4]
    raw = bytes.fromhex('0488ADE4') + raw[4:]
    return b58e(raw + hashlib.sha256(hashlib.sha256(raw).digest()).digest()[:4])


def join_wrapped(t):
    """Rejoin base58 keys that a doc line-wrapped (78-char xprv + next fragment)."""
    pat = re.compile(r'([1-9A-HJ-NP-Za-km-z]{50,})[ \t]*\r?\n[ \t]*([1-9A-HJ-NP-Za-km-z]{10,})')
    for _ in range(3):
        t2 = pat.sub(r'\1\2', t)
        if t2 == t:
            break
        t = t2
    return t


def balance(a):
    for api in ('https://mempool.space/api/address/%s', 'https://blockstream.info/api/address/%s'):
        try:
            s = json.loads(get(api % a)).get('chain_stats') or {}
            return s.get('funded_txo_sum', 0) - s.get('spent_txo_sum', 0)
        except Exception:
            continue
    return -1


def scan(label, text, pause=0.3):
    from bip_utils import (Bip32Secp256k1, Bip32Ed25519Slip, WifDecoder, Secp256k1PrivateKey,
                           P2WPKHAddrEncoder, P2SHAddrEncoder, P2PKHAddrEncoder)
    text = join_wrapped(text)
    keys = sorted(set(re.findall(r'\b[xyz]prv[1-9A-HJ-NP-Za-km-z]{60,}', text)))
    wifs = sorted(set(re.findall(r'\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b', text)))
    rows = []
    for k in keys:
        b = None
        for ctor in (Bip32Secp256k1, Bip32Ed25519Slip):
            try:
                b = ctor.FromExtendedKey(slip132(k)); break
            except Exception:
                continue
        if b is None:
            rows.append((k[:12], 'trunc' if re.search(re.escape(k) + r'\.\.\.', text) else '?',
                         '-', -2, k)); continue
        ed = isinstance(b, Bip32Ed25519Slip)
        for p in (84, 49, 44):
            if ed and p in (84, 49):
                continue
            pk = b.ChildKey(p + H).ChildKey(H).ChildKey(H).ChildKey(0).ChildKey(0).PublicKey()
            if not ed:
                pk = pk.KeyObject()
                rows += [(k[:12], str(p), P2WPKHAddrEncoder.EncodeKey(pk, hrp='bc'), None, k),
                         (k[:12], str(p), P2SHAddrEncoder.EncodeKey(pk, net_ver=b'\x05'), None, k),
                         (k[:12], str(p), P2PKHAddrEncoder.EncodeKey(pk, net_ver=b'\x00'), None, k)]
            else:
                rows.append((k[:12], str(p), P2WPKHAddrEncoder.EncodeKey(pk, hrp='bc'), None, k))
    for w in wifs:
        try:
            priv = WifDecoder.Decode(w)[0]
            pk = Secp256k1PrivateKey.FromBytes(priv).PublicKey()
            rows += [(w[:12], 'wif', P2WPKHAddrEncoder.EncodeKey(pk, hrp='bc'), None, w),
                     (w[:12], 'wif', P2PKHAddrEncoder.EncodeKey(pk, net_ver=b'\x00'), None, w)]
        except Exception:
            rows.append((w[:12], 'wif', '-', -2, w))
    seen_k, seen_a, hits = set(), set(), 0
    for tag, p, a, bal, full in rows:
        if (a, tag) in seen_k or (a != '-' and a in seen_a):
            continue
        seen_k.add((a, tag)); seen_a.add(a)
        if bal is None:
            bal = balance(a); time.sleep(pause)
        if bal is not None and bal > 0:
            hits += 1
        if bal and bal > 0 or SHOW_ZERO:
            row = '%s\t%s\t%s\t%s\t%s' % (label, tag, p, a, bal)
            if PRINT_KEY:
                row += '\t' + full
            print(row, flush=True)
    return hits


def report(label, text, url, pause=0.3):
    if not re.search(r'[xyz]prv[1-9A-HJ-NP-Za-km-z]{60,}|[5KL][1-9A-HJ-NP-Za-km-z]{50,51}',
                     join_wrapped(text)):
        return 0
    n = scan(label, text, pause)
    if n:
        print('# FUNDED %d x %s' % (n, url), file=sys.stderr, flush=True)
    return n


def keyish(t):
    return bool(re.search(r'[xyz]prv[1-9A-HJ-NP-Za-km-z]{60,}|[5KL][1-9A-HJ-NP-Za-km-z]{50,51}',
                          join_wrapped(t)))


def do_gist(maxg, queries):
    ID = re.compile(r'href="/([A-Za-z0-9][\w.-]*)/([0-9a-f]{32})"')
    seen, gists = set(), []
    for q in queries:
        try:
            doc = txt_of('https://gist.github.com/search?' + urllib.parse.urlencode({'q': q}))
        except Exception as e:
            print('# gist %r: %s' % (q, e), file=sys.stderr); continue
        add = 0
        for u, gid in ID.findall(doc):
            if (u, gid) not in seen:
                seen.add((u, gid)); gists.append((u, gid)); add += 1
        print('# gist %-16r +%d (total %d)' % (q, add, len(gists)), file=sys.stderr)
        if len(gists) >= maxg:
            break
        time.sleep(4)
    hits = 0
    for u, gid in gists[:maxg]:
        url = 'https://gist.github.com/%s/%s' % (u, gid)
        try:
            t = txt_of('https://gist.githubusercontent.com/%s/%s/raw' % (u, gid))
        except Exception as e:
            print('# %s: %s' % (url, e), file=sys.stderr); continue
        hits += report('gist:%s/%s' % (u, gid), t, url)
    print('# %d gists, %d funded' % (min(len(gists), maxg), hits), file=sys.stderr)


def gh_api(u, accept=None):
    h = dict(GH)
    if accept:
        h['Accept'] = accept
    return get(u, h)


def do_gh(q, pages, maxf):
    if not TOK:
        sys.exit('set GITHUB_TOKEN (classic PAT, scopes repo[,gist])')
    if 'in:' not in q:
        q += ' in:file'
    items = []
    for p in range(1, pages + 1):
        u = 'https://api.github.com/search/code?' + urllib.parse.urlencode(
            {'q': q, 'per_page': 100, 'page': p})
        for a in range(5):
            try:
                j = json.loads(gh_api(u)); break
            except urllib.error.HTTPError as e:
                if e.code in (403, 429):
                    r = int((e.headers or {}).get('X-RateLimit-Reset') or 0)
                    w = max(6, min(65, r - int(time.time()))) if r else 20
                    print('# limit, wait %ss' % w, file=sys.stderr); time.sleep(w)
                else:
                    print('# %s' % e, file=sys.stderr); time.sleep(5)
        else:
            break
        items += j.get('items') or []
        print('# page %d: %d items of %s' % (p, len(items), j.get('total_count')), file=sys.stderr)
        if len(items) >= maxf:
            break
        time.sleep(6.5)          # code_search = 10 req/min
    hits = 0
    for it in items[:maxf]:
        repo, path, sha = it['repository']['full_name'], it['path'], it['sha']
        url = 'https://github.com/%s/blob/%s/%s' % (repo, sha, path)
        try:
            t = base64.b64decode(json.loads(gh_api(
                'https://api.github.com/repos/%s/git/blobs/%s' % (repo, sha)))['content']).decode(
                    'utf8', 'replace')
        except Exception as e:
            print('# %s: %s' % (path, e), file=sys.stderr); continue
        hits += report('%s/%s@%s' % (repo, path, sha[:10]), t, url)
    print('# %d files, %d funded' % (min(len(items), maxf), hits), file=sys.stderr)


def do_repos(maxr, maxf):
    if not TOK:
        sys.exit('set GITHUB_TOKEN')
    ok = ('.env', '.txt', '.md', '.json', '.yaml', '.yml', '.toml', '.ini', '.cfg', '.conf',
          '.py', '.js', '.ts', '.rb', '.go', '.rs', '.sh', '.ps1', '.java', '.php', '.kt',
          '.properties', '.xml', '.sql', '.key', '.pem', 'README', 'Dockerfile', 'Makefile')
    repos, page = [], 1
    while page <= 10:
        j = json.loads(gh_api('https://api.github.com/user/repos?affiliation=owner,'
                              'collaborator,organization_member&per_page=100&page=%d' % page))
        if not j:
            break
        repos += j; page += 1
    print('# %d repos' % len(repos), file=sys.stderr)
    done = hits = 0
    for r in repos[:maxr]:
        full, br = r['full_name'], r.get('default_branch') or 'main'
        try:
            tree = json.loads(gh_api('https://api.github.com/repos/%s/git/trees/%s?recursive=1'
                                     % (full, urllib.parse.quote(br)))).get('tree') or []
        except Exception as e:
            print('# %s: %s' % (full, e), file=sys.stderr); continue
        cand = [n['path'] for n in tree if n.get('type') == 'blob'
                and (n.get('size') or 0) < 300_000 and (n['path'].endswith(ok) or '.env' in n['path'])]
        sha_of = {n['path']: n.get('sha') for n in tree if n.get('type') == 'blob'}
        print('# %s: %d candidates' % (full, len(cand)), file=sys.stderr)
        for path in cand[:maxf]:
            try:
                t = base64.b64decode(json.loads(gh_api(
                    'https://api.github.com/repos/%s/git/blobs/%s'
                    % (full, sha_of[path])))['content']).decode('utf8', 'replace')
            except Exception:
                continue
            done += 1
            hits += report('%s/%s' % (full, path), t,
                           'https://github.com/%s/blob/%s/%s' % (full, br, path))
    print('# %d files, %d funded' % (done, hits), file=sys.stderr)


def do_sgfiles(pattern, filters):
    """Same search, prints repo/commit/path only (fast: no fetch, no balances)."""
    qs = 'patternType:regexp /%s/ %s count:300' % (pattern, ' '.join(filters))
    u = 'https://sourcegraph.com/.api/search/stream?' + urllib.parse.urlencode(
        {'q': qs, 'v': 'V3', 'display': '300'})
    r = None
    for a in range(5):
        try:
            r = urllib.request.urlopen(urllib.request.Request(
                u, headers={'User-Agent': 'Mozilla/5.0', 'Accept': 'text/event-stream'}), timeout=90)
            break
        except urllib.error.HTTPError as e:
            w = 45 + 15 * a if e.code in (403, 429) else 10 * (a + 1)
            print('# %s wait %ss' % (e, w), file=sys.stderr); time.sleep(w)
    if r is None:
        return
    ev, seen = None, set()
    for raw in r:
        line = raw.decode('utf8', 'replace').rstrip('\n')
        if line.startswith('event: '):
            ev = line[7:]; continue
        if ev != 'matches' or not line.startswith('data: '):
            continue
        for m in json.loads(line[6:]):
            k = (m.get('repository'), m.get('commit'), m.get('path'))
            if k not in seen:
                seen.add(k); print('\t'.join(k), flush=True)
    print('# %d files' % len(seen), file=sys.stderr)


def do_sg(pattern, filters):
    qs = 'patternType:regexp /%s/ %s count:300' % (pattern, ' '.join(filters))
    u = 'https://sourcegraph.com/.api/search/stream?' + urllib.parse.urlencode(
        {'q': qs, 'v': 'V3', 'display': '300'})
    r = None
    for a in range(5):
        try:
            r = urllib.request.urlopen(urllib.request.Request(
                u, headers={'User-Agent': 'Mozilla/5.0', 'Accept': 'text/event-stream'}), timeout=90)
            break
        except urllib.error.HTTPError as e:
            w = 45 + 15 * a if e.code in (403, 429) else 10 * (a + 1)
            print('# %s wait %ss' % (e, w), file=sys.stderr); time.sleep(w)
    if r is None:
        return
    ev, files, seen = None, [], set()
    for raw in r:
        line = raw.decode('utf8', 'replace').rstrip('\n')
        if line.startswith('event: '):
            ev = line[7:]; continue
        if ev != 'matches' or not line.startswith('data: '):
            continue
        for m in json.loads(line[6:]):
            k = (m.get('repository'), m.get('commit'), m.get('path'))
            if k not in seen:
                seen.add(k); files.append(k)
    print('# %d files' % len(files), file=sys.stderr)
    hits = 0
    for repo, commit, path in files:
        try:
            t = txt_of('https://raw.githubusercontent.com/%s/%s/%s' % (repo, commit, path))
        except Exception:
            continue
        hits += report('%s/%s' % (repo, path), t,
                       'https://github.com/%s/blob/%s/%s' % (repo, commit, path))
    print('# %d files, %d funded' % (len(files), hits), file=sys.stderr)


def do_check(addr, since=None):
    """Independent verdict for one address. Implements the kill criterion:
    funded balance zero at a stated height, plus whether coins moved after `since`."""
    for api in ('https://mempool.space/api', 'https://blockstream.info/api'):
        try:
            tip = int(txt_of(api + '/blocks/tip/height').strip())
            info = json.loads(get(api + '/address/' + addr))
            txs = json.loads(get(api + '/address/%s/txs' % addr))
            break
        except Exception:
            continue
    else:
        sys.exit('both explorers failed for ' + addr)
    ch, mp = info.get('chain_stats') or {}, info.get('mempool_stats') or {}
    conf = ch.get('funded_txo_sum', 0) - ch.get('spent_txo_sum', 0)
    unconf = mp.get('funded_txo_sum', 0) - mp.get('spent_txo_sum', 0)
    print('address   %s' % addr)
    print('tip       %d' % tip)
    print('confirmed %d sats  (%d tx)' % (conf, ch.get('tx_count', 0)))
    print('mempool   %d sats  (%d tx)' % (unconf, mp.get('tx_count', 0)))
    out = []
    for t in txs if isinstance(txs, list) else []:
        net = sum(v.get('value', 0) for v in t.get('vout', []) if addr in (v.get('scriptpubkey_address') or ''))
        net -= sum((t.get('vin') or [{}])[0].get('prevout', {}).get('value', 0)
                   for v in t.get('vin', []) if (v.get('prevout') or {}).get('scriptpubkey_address') == addr)
        st = t.get('status') or {}
        out.append((st.get('block_time', 0), st.get('block_height'), t.get('txid'), net))
    if out:
        print('last tx   %s net %+d at height %s' % (out[0][2][:16], out[0][3], out[0][1]))
    verdict = 'EMPTY' if conf <= 0 and unconf <= 0 else 'LIVE'
    if since:
        import datetime
        ts = int(datetime.datetime.fromisoformat(since.replace('Z', '+00:00')).timestamp())
        spend_after = [o for o in out if o[3] < 0 and o[0] > ts]
        if spend_after and verdict == 'EMPTY':
            verdict = 'DRAINED'
        elif spend_after:
            verdict = 'PARTIAL'
    print('verdict   %s%s' % (verdict, '  (vs %s)' % since if since else ''))
    return verdict


def do_key(k):
    print('# key %s%s' % (k[:16], '...' if len(k) > 16 else ''), file=sys.stderr)
    scan('user', k, 0.3)


def do_keyfile(path):
    scan('file:%s' % os.path.basename(path), open(path, 'r', errors='replace').read(), 0.3)


if __name__ == '__main__':
    a = [x for x in sys.argv[1:] if x not in ('-a', '-k')]
    if not a:
        sys.exit(__doc__)
    mode = a[0]
    if mode == 'gist':
        do_gist(int(a[1]), a[2:])
    elif mode == 'gh':
        do_gh(a[1], int(a[2]), int(a[3]))
    elif mode == 'repos':
        do_repos(int(a[1]) if len(a) > 1 else 100, int(a[2]) if len(a) > 2 else 400)
    elif mode == 'sg':
        do_sg(a[1], a[2:])
    elif mode == 'sgfiles':
        do_sgfiles(a[1], a[2:])
    elif mode == 'key':
        do_key(a[1])
    elif mode == 'keyfile':
        do_keyfile(a[1])
    elif mode == 'check':
        do_check(a[1], a[2] if len(a) > 2 else None)
    else:
        sys.exit(__doc__)
