# Nicholei

Template-driven vulnerability scanner for mobile pentesting. It works like
[nuclei](https://github.com/projectdiscovery/nuclei), but its inputs are mobile ones: a **MobSF
report**, an **APK/IPA**, or a **decompiled tree**. Values that one template extracts (keys, URLs,
versions) feed the next template, which can run an external tool (e.g.
[GapiChecker](https://github.com/z3n70/GapiChecker)) or a live HTTP check. The result is graded
with the right severity.

```
[google-api-key-exposed] [mobsf,file] [info] com.acme.app @ mobsf:secrets[0] (+3) [google_api_key=AIzaSy...]
[google-api-key-unrestricted:high-cost-apis] [exec] [high] com.acme.app @ gapichecker: 15. APIKey Place Detail $17 Per 1000 Request (+1) [vulnerable_api=Place Detail $17 Per 1000 Request,Text Search-Place $32 Per 1000 Request] <google_api_key=AIzaSy...>
[google-api-key-unrestricted:billable-apis] [exec] [medium] com.acme.app @ gapichecker: 2. APIKey Staticmap $2 Per 1000 Request (+1) [vulnerable_api=Staticmap $2 Per 1000 Request,Geocode $10 Per 1000 Request] <google_api_key=AIzaSy...>
[android-vulnerable-os-version:unpatched] [mobsf] [high] com.acme.app @ mobsf:manifest_analysis.manifest_findings[0] [android_version=5.0-5.0.2] [min_sdk_level=21]
```

## Install

```bash
pip install ./nicholei        # or: pipx install ./nicholei   (needs Python 3.9+)
nicholei -install             # optional: pre-install every tool now instead of on first use
nicholei -tools               # what is installed / how MobSF will be run
```

Nicholei is standalone. It installs the tools its templates need and runs MobSF itself, so the only
host requirements are Python and **either** the tools' runtimes **or** Docker:

| Component | How Nicholei provides it |
|---|---|
| **MobSF** | uses a local install if found (Exegol's `/opt/tools/MobSF`, `mobsf` on PATH, `--mobsf-bin`), otherwise starts the official Docker image bound to `127.0.0.1`. Each run gets a random API key, and the service is stopped when the scan ends. Reports are cached in `~/.nicholei/reports/<apk-md5>.json`, so MobSF only runs for new apps (or `--rescan`). |
| **GapiChecker** | downloaded at a pinned commit, `gmaps.rb` verified against a pinned sha256, gems installed into the tool's own folder. Runs natively when `ruby`/`gem` exist, otherwise in a `ruby:3.2-slim` container. |

Everything lives in `~/.nicholei` (`--home` / `NICHOLEI_HOME`): `tools/`, `reports/`, `logs/`.
Templates install their tools lazily, so GapiChecker is only fetched the first time an app actually
contains a Google API key. `--no-install` turns that off, and `-update-tools` reinstalls everything.

## Usage

```bash
# the whole pipeline from just the app: MobSF scan -> templates -> GapiChecker -> live checks
nicholei -a app.apk -me findings.md -je findings.json -sresp evidence/

# existing MobSF report (+ decompiled sources for the file templates)
nicholei -r report.json -d ./jadx_out

# reuse a MobSF server you already run
nicholei -a app.apk --mobsf-url http://127.0.0.1:8000 --mobsf-key $MOBSF_API_KEY

# iOS: a decrypted IPA (see "Scanning an IPA" below)
nicholei --ipa app-decrypted.ipa -me findings.md

# no MobSF at all: only the file templates, scanning the APK/IPA directly
nicholei -a app.apk --mobsf-mode off
nicholei --ipa app.ipa --mobsf-mode off

# check one key you already have
nicholei -id google-api-key-unrestricted -var google_api_key=AIza...

# filters (nuclei-compatible flags)
nicholei -r report.json -tags google,firebase -s high,critical
nicholei -tl            # list templates: severity / protocols / requires / produces
nicholei -validate -t ./my-templates
```

| Flag | Meaning |
|---|---|
| `-a` (aliases `--apk`, `--ipa`) / `-r` / `-d` | app archive (APK/AAB/XAPK/IPA) / MobSF report / decompiled or extracted directory |
| `--mobsf-mode auto\|local\|docker\|off`, `--mobsf-bin`, `--mobsf-image`, `--mobsf-keep` | how the automatic MobSF is run |
| `--mobsf-url`, `--mobsf-key`, `--hash` | use an existing MobSF server instead |
| `--rescan`, `--save-report` | bypass the report cache / keep a copy of the report |
| `-install [TOOL...]`, `-update-tools`, `-tools`, `--no-install`, `--home` | tool management |
| `-t`, `-w` | template / workflow paths (default: bundled templates); `-w google-api-key` names a bundled workflow |
| `-tags`, `-etags`, `-id`, `-eid`, `-pt` | template filters (`-id`/`-eid` accept globs) |
| `-s` | only **report** these severities (all templates still run, so chains keep working) |
| `-var k=v` | set a variable (also satisfies `requires:`) |
| `--tool name=path` | use your own copy of a tool instead of the managed one (`.rb`/`.py`/`.jar` run with their interpreter) |
| `--no-exec` / `--offline` | turn off external tools / live HTTP checks |
| `-proxy`, `-k`, `-timeout` | HTTP options (route live checks through Burp) |
| `-o`, `-j`, `-je`, `-me` | text/JSONL output file, JSONL stdout, JSON export, Markdown report |
| `-sresp DIR` | keep each tool's raw output (command, exit code, stdout/stderr) and every HTTP exchange as evidence |
| `--no-chain` | don't auto-add producer templates for unmet `requires` |
| `-v`, `-debug`, `-silent`, `-nc` | verbosity / colors |

## Scanning an IPA

```bash
nicholei --ipa app-decrypted.ipa -me findings.md      # MobSF iOS analysis + Nicholei's own iOS checks
nicholei -d ./Payload/MyApp.app                       # an extracted .app folder works too
```

**Use a decrypted IPA.** An IPA pulled from the App Store has a FairPlay-encrypted executable:
binary analysis, strings and the secrets compiled into it are unreadable. Nicholei detects this
(`cryptid` in the Mach-O, or MobSF's verdict) and prints a coverage warning instead of a clean
result. Dump a decrypted copy from a jailbroken device (frida-ios-dump, bagbak, flexdecrypt) or ask
the client for a development / ad-hoc build.

The iOS templates read two sources and merge them: when both report the same issue it becomes one
finding with both locations.

| Source | What it covers |
|---|---|
| MobSF (auto-started, as for APKs) | ATS, Mach-O checksec, dylib/framework hardening, insecure binary APIs, Swift/ObjC rules, permissions, URL schemes, file analysis, trackers, domains, Firebase |
| Nicholei's file checks (always, and the only source with `--mobsf-mode off`) | main `Info.plist` (binary plists are decoded): ATS and its exceptions, URL schemes, usage descriptions, MinimumOSVersion, file sharing / open-in-place; the main executable and every framework through a built-in Mach-O parser (PIE, stack canary, ARC, rpath, encryption, minimum OS); `get-task-allow` in `embedded.mobileprovision` / the code signature; secrets, Google API keys and Firebase URLs in every file, including `GoogleService-Info.plist` and the executable |

The Mach-O checks mirror MobSF's: stack canary means both `___stack_chk_fail` and `___stack_chk_guard`
are imported, and ARC means `_objc_release` or `_swift_release` is imported. For fat binaries the
arm64 slice is analysed. Only the main app's `Info.plist` counts for ATS, because iOS ignores ATS
keys in frameworks.

## How chaining works

1. `exposures/google-api-key-exposed.yaml` (info) pulls `AIza...` keys out of MobSF `secrets` /
   `strings` and out of every file in the APK or decompiled tree, with a **named extractor**
   `google_api_key`.
2. `cloud/google-api-key-unrestricted.yaml` declares `requires: [google_api_key]`. The engine runs it
   once for each distinct key, passing the key to GapiChecker on stdin.
3. GapiChecker's output is split into one record per Google API. Each record is graded by the
   matchers. The **most severe matching matcher sets the severity**, and findings are grouped per
   severity:

| Matcher | Severity | APIs accepted by the key |
|---|---|---|
| `high-cost-apis` | high | ≥ $17 / 1000 requests: Find Place, Place Details, Nearby Search, Text Search, Roads Speed Limits |
| `billable-apis` | medium | other paid APIs: Static Maps, Street View, Directions, Geocoding, Distance Matrix, Custom Search, Roads, ... |
| `no-cost-apis` | low | Maps Embed (free) |

A key that GapiChecker reports as "Not Vulnerable" everywhere produces no finding beyond the info
exposure. You can change the grading by editing the `severity:` of each matcher.

Chaining needs no workflow file. Rounds repeat until no new (template, input) pair appears. If you
select only a consumer template (`-id google-api-key-unrestricted -r report.json`), its producers
are added automatically. Explicit nuclei-style workflows are also supported (`-w google-api-key`).
In a workflow, a subtemplate runs only when its parent matched.

If a tool exits non-zero, or prints nothing that matches the template's `split` pattern (a missing
gem, a changed output format), Nicholei logs a warning instead of silently reporting "no findings".
Run with `-sresp` to keep the raw output that backs a negative result.

> **Check GapiChecker hits before reporting them.** Its checks are coarse: some of them mark any
> response that isn't a known denial string or status code as "Vulnerable" (e.g. Geolocation, Place
> Photo). Every finding includes the PoC URLs (`poc`), so open them and confirm that Google really
> returned data.

## Static-analysis catalogue (64 templates)

These templates cover the static part of a mobile pentest, mapped to OWASP MASVS v2 / MASTG. Run
`nicholei -tl` for the full list with severities, and filter with `-tags` (e.g. `-tags secret`,
`-tags network`, `-tags resilience`).

| Area (MASVS) | Android | iOS / both |
|---|---|---|
| **Platform & manifest** (PLATFORM) | debuggable, test-only build, allowBackup, vulnerable/outdated minSdk, outdated targetSdk, exported components (unprotected / weak permission), task hijacking (StrandHogg), unverified App Links, content-provider permissions, dialer secret codes, data-SMS port receivers, high intent priority, deep-link inventory, permissions (dangerous + high-risk), catch-all for other MobSF manifest rules | URL-scheme inventory, permissions, unsupported minimum iOS version, Documents exposed through file sharing / open-in-place |
| **Network** (NETWORK) | cleartext traffic (manifest + NSC), NSC trusting user CAs, pinning bypass / debug-override certs, pin expiry, trust-all TrustManager / hostname verifier / WebView SSL errors | ATS arbitrary loads, weak ATS exceptions (WebView/media loads, TLS < 1.2, no forward secrecy...), cleartext HTTP URL review list |
| **Crypto** (CRYPTO) | ECB, CBC padding oracle, RSA without OAEP, weak ciphers, static IVs, MD5/SHA-1, insecure random | weak crypto / hash / random APIs in the Mach-O binary |
| **Storage & secrets** (STORAGE) | world-readable files, external storage, temp files, logging, clipboard, hardcoded data | private keys, AWS keys, 14 third-party token formats (Slack, Stripe, GitHub, SendGrid, FCM, Telegram, OpenAI, Azure...), JWTs, Sentry DSNs, credentials in URLs, named secrets in resources, bundled certificates/keystores, Google API key (+ GapiChecker) |
| **Code** (CODE) | WebView remote debugging / JS bridge / file access, raw SQL, Jackson deserialization, hidden UI, IP disclosure, signing certificate (debug key, Janus, SHA-1), native-library hardening (canary, NX, PIE, RELRO, FORTIFY, RPATH), catch-all for other MobSF code rules, DEX fallback when MobSF code analysis is missing | binary hardening (PIE, canary, ARC, symbols, rpath, encryption), dylib/framework hardening, banned C functions, MobSF Swift/ObjC rules, builds signed with `get-task-allow` |
| **Resilience** (RESILIENCE) | missing root / tamper / debugger detection, pinning, FLAG_SECURE, tapjacking protection; RASP SDK detection (Talsec, Promon, Approov, Zimperium, Appdome, DexGuard...); APKiD packer/obfuscator/anti-analysis | - |
| **Privacy / supply chain** | - | trackers, malicious / sanctioned-country domains, email addresses |
| **Cloud** | - | Firebase open DB / Remote Config (MobSF live checks), Firebase DB re-check (http), Google API key restrictions (GapiChecker) |

**Severity policy.** MobSF-backed checks keep MobSF's grading (high stays high, warning becomes
medium, info stays info), with these documented exceptions:

1. **Native/framework binary hardening** is low/info, because it is defence in depth and still needs a
   separate memory-corruption bug.
2. **"Missing protection" checks** are low/info, because they are static observations to confirm
   dynamically.
3. **MobSF's `su` rule** is info, because root-detection libraries trigger it.
4. **iOS `rpath-set`** is info: Xcode adds `@executable_path/Frameworks` to every app, and the signed,
   read-only bundle prevents dylib hijacking.
5. **ATS `local-networking`** is medium (MobSF: high), because it only covers local-network hosts.

Edit `severity:`, or override thresholds with `-var` (`-var min_target_sdk=35`,
`-var min_ios_major=17`), to fit your methodology.

**False-positive guards.** When MobSF's code analysis failed (e.g. JADX refused to run), Nicholei
prints a coverage warning and puts it at the top of the Markdown report. "Missing protection"
checks then stay silent instead of claiming the app has none, and the DEX fallback scans the
`classes*.dex` files directly. Root, tamper and debugger gaps are also suppressed when a commercial
RASP SDK is present.

## Writing templates

```yaml
id: my-check                       # unique, lowercase
info:
  name: Human readable title
  author: you
  severity: medium                 # default; matchers may override
  description: ...
  impact: ...
  remediation: ...
  reference: [https://...]
  classification: {cwe-id: CWE-798, owasp-mobile: "M1:2024", masvs: MASVS-STORAGE-1}
  tags: android,secret
  platform: android,ios            # skipped automatically for the other platform

requires: [some_var]               # optional: run once per value of {{some_var}}
variables:                         # optional static/derived variables
  api: "https://example.com/{{package_name}}"

mobsf:                             # one or more protocol blocks: mobsf / file / exec / http
  - select: [manifest_analysis.manifest_findings[*]]
    matchers-condition: or         # and | or
    matchers:
      - type: dsl                  # word | regex | dsl | status | size
        name: bad
        severity: high             # nicholei extension: per-matcher severity
        dsl: ['item.rule == "x" && int(report.min_sdk) < 29']
    extractors:
      - type: regex                # regex | json | dsl
        name: some_value           # named -> becomes a chain variable
        regex: ['minSdk=(\d+)']
        group: 1
        # internal: true           # chain-only, hidden from output
```

**Protocols**

| Protocol | Keys | Event = | Parts / variables |
|---|---|---|---|
| `mobsf` | `select` (path list, default `$`) | each selected report element | `item`, `key`, global `report` |
| `file` | `extensions` (`all` default), `exclude` globs, `max-size`, `default-excludes`, `macho: true` (only Mach-O binaries, any size) | each file (media/fonts skipped; binary plists decoded to XML) | `content`, `path`, and with `macho: true` a `macho` dict: `arch`, `archs`, `fat`, `filetype`, `pie`, `stack_canary`, `arc`, `rpath`, `encrypted`, `has_encryption_info`, `code_signature`, `min_os`, `get_task_allow`, `allow_stack_execution` |
| `exec` | `command` (list), `stdin`, `tool {name, paths, install}`, `timeout`, `split`, `strip-ansi`, `env`, `cwd` | whole output, or each `split` record | `stdout`, `stderr`, `exit_code`, `record`, `tool_path` |
| `http` | `method`, `url` (list), `headers`, `body`, `redirects`, `timeout` | each response | `body`, `header`, `all`, `status_code`, `url`, `content_length`, `content_type` |

**Selector paths** (mobsf `select`, json extractors): `a.b`, `list[*]`, `dict.*`, `list[0]`, `list[-1]`,
`perm['android.permission.CAMERA']`, `$` = whole report.

**DSL**: Python or nuclei operators (`== != < > in not in and or && || !`). Functions:
`contains, contains_any, contains_all, regex, regex_find, regex_all, len, int, to_number, lower,
upper, trim, replace, split, join, starts_with, ends_with, url_encode, url_decode, base64,
base64_decode, md5, sha1, sha256, to_json, from_json, default, unique, keys, values, head, pluck,
min, max`. `pluck(list, key)` takes `item[key]` from dict entries and keeps plain entries, for report
fields whose shape differs between platforms. Unknown variables evaluate to `null`, and `"21" < 29`
compares numerically. The evaluator is sandboxed: no attribute calls, no dunders, no imports.

Regexes inside DSL strings follow Python string rules, so write `\\b` for a word boundary and `\\1`
for a backreference: a single `\b` would be a backspace character. `nicholei -validate` rejects
these two cases. Other escapes (`\s`, `\d`, `\.`) work either way.

**Global variables**: `target, platform, package_name, bundle_id, app_name, file_name, version_name,
version_code, min_sdk, target_sdk, min_os_version, md5, sha256, report` + anything from `-var`. For
iOS targets, also `ios_info_plist`, `ios_executable` and `ios_app_dir` (paths of the main app bundle,
so file templates can target it rather than frameworks).

**Grouping**: all events of one template run that share (matcher, severity) are merged into one
finding, with every location, extracted value and evidence snippet attached.

**One or many results per item**: by default the most severe matching matcher names the result. Set
`match-all: true` on a block when one item can have several independent problems (e.g. a library
missing both stack canary and RELRO); every matching matcher then yields its own finding. Bind an
extractor to one matcher with `matcher: <name>` so its values only appear on that finding.

**Template variables** (`variables:`) are defaults: `-var name=value` overrides them, which is how
thresholds like `min_target_sdk` are tuned per engagement.

## Adding a tool

Tools are YAML manifests too: bundled ones live in `nicholei/tools/`, and your own (or overrides) go
in `~/.nicholei/tools.d/`. A template then just says `tool: <id>`:

```yaml
id: mytool
version: 1.2.3                         # bump it and installs are refreshed automatically
methods:                               # first method whose `requires` are on PATH wins
  - id: native
    requires: [python3]
    install:
      - download:                      # zip/tar extracted safely (no path traversal), hashes verified
          url: https://example.com/mytool-1.2.3.zip
          strip-components: 1
          verify: {mytool.py: <sha256>}
      - run: ["{{python}}", -m, pip, install, --target, "{{dir}}/lib", requests]   # argv, never a shell
    env: {PYTHONPATH: "{{dir}}/lib"}
    command: ["{{python}}", "{{dir}}/mytool.py"]
    check: ["{{python}}", -c, "import requests"]                  # post-install self-test
  - id: docker
    requires: [docker]
    ...
```

Manifest variables: `{{dir}}` (install folder), `{{home}}`, `{{python}}`, `{{uid}}`, `{{gid}}`, `{{os}}`.

## Safety

* `exec` never uses a shell. Each argv element is interpolated on its own, so a malicious string
  inside the app under test can't inject arguments or commands. Secrets go to tools via `stdin`.
* Exec templates run local programs, so only load templates you trust. `--no-exec` turns them off.
* Managed tools are pinned and hash-verified, so an upstream change can't silently replace the
  code that runs. A failed verification or self-check deletes the install.
* The auto-started MobSF only listens on `127.0.0.1` and gets a fresh random API key on every run.
* Live checks are read-only (Firebase uses `shallow=true`). `--offline` turns every HTTP template off.
  `-proxy` sends that traffic through Burp for evidence.

## Development

```bash
python -m unittest discover -s tests -v
```

The tests run offline. `tests/fixtures/fake_gapichecker.py` copies GapiChecker's exact output
format, so the real GapiChecker template is exercised without Ruby or any request to Google.
