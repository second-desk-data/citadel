# Test evidence: Second Desk Citadel v1

Every number in the listing copy comes from this record. The
suites were run twice: once in the engines' home repos before
the fusion, and once inside this repo after it, so the record
shows the engines passed on their own and still pass carried
into Citadel unchanged.

## The reused engines, in their home repos (baseline)

```
Trust (~/workspace/glama-flagships/trust-server):
python3 -m unittest discover -s tests
Ran 16 tests in 96.047s
OK

Bulwark server (~/workspace/glama-flagships/bulwark/server):
PYTHONPATH=src:. python3 -m unittest discover -s tests -t .
Ran 38 tests in 5.282s
OK

Bulwark canary (~/workspace/glama-flagships/bulwark/canary):
python3 -m unittest discover -s tests -t .
Ran 11 tests in 1.803s
OK
```

## All four suites inside this repo

```
Trust engine suite (tests/test_trust_engine.py):
python3 -m unittest discover -s tests -p "test_trust_engine.py"
Ran 16 tests in 83.003s
OK

Bulwark engine suite (tests/bulwark_tests/):
PYTHONPATH=. python3 -m unittest discover -s tests/bulwark_tests -t .
Ran 38 tests in 4.081s
OK

Canary suite (canary/tests/):
cd canary && python3 -m unittest discover -s tests -t .
Ran 11 tests in 1.583s
OK

Citadel suite, the new layers (tests/test_citadel.py):
python3 -m unittest discover -s tests -p "test_citadel.py"
Ran 12 tests in 1.478s
OK
```

Total: 77 tests, 77 passing.

The Trust suite is slow because full mode capsule verification
re runs the demo capsule's bundled proof checks in separate
processes. That is the engine working as designed, not a hang.

## New layer evidence: pin and watch

From the Citadel suite, against a fixture tree of three files:

- pin_snapshot wrote a manifest with file_count 3.
  pin_verify on the untouched tree returned status INTACT,
  added [], removed [], changed [], unchanged_count 3, and
  both manifest integrity checks true.
- After one file was edited, one added, and one deleted,
  pin_verify returned status CHANGED and named all three:
  changed ["src/engine.py"], added ["extra.py"],
  removed ["README.md"], unchanged_count 1.
- After a hash inside the manifest's own file table was
  rewritten by hand, pin_verify returned status
  MANIFEST_NOT_TRUSTED with tree_digest_matches false. The
  manifest cannot be quietly edited to bless a changed tree.
- With CITADEL_PIN_KEY set, the manifest carried an HMAC
  signature; verification with the same key returned
  signature_matches true and status INTACT, and verification
  with a wrong key returned signature_matches false and
  status MANIFEST_NOT_TRUSTED.

## New layer evidence: continuous recheck

End to end run against a fixture package with planted
problems (a secret shaped string file, an install script,
network code, an executable), printed from the run itself:

```
RECHECK RUN 1: first_run=True verdict_level=action_needed findings=7
RECHECK RUN 2: diff_counts={'fixed': 2, 'new': 0, 'still_open': 5}
FIXED:
  - [high] Secret shaped string: GitHub token in secret.py line 7
  - [high] Secret shaped string: secret assigned in code in secret.py line 8
STILL OPEN (first 4):
  - [low] Executable file in the package: run.sh
  - [medium] Install or setup script: setup.py
  - [medium] Code opens network connections: net.py line 12 (requests call)
  - [medium] Code opens network connections: net.py line 3 (socket module)
NEW: []
```

Between the runs, exactly one weakness was fixed: the secret
shaped strings were taken out of secret.py and read from the
environment instead. The diff names both secret findings as
fixed, keeps the install script and the rest as still open,
and reports nothing new. That is the behavior the listing
copy claims, no more and no less.

## New layer evidence: canary status

The Citadel suite wrote an alert log in the exact format the
Bulwark canary listener writes (three records: two touches of
one decoy, one touch of a second) and canary_status folded it
to total_touches 3, distinct_decoys_touched 2, with the first
decoy's count at 2 and its last_seen at the later timestamp.
A missing log returns log_found false and zero touches, in
plain words.

## Transport proof and the combined verdict

A real stdio session against mcp_server.py as a subprocess
(initialize, tools/list, then one tools/call), printed from
the run:

```
SERVER STDERR: Second Desk Citadel MCP server: 18 tools, transport=stdio
TOOLS/LIST COUNT: 18
FULL_ASSESSMENT verdict_level: action_needed
FULL_ASSESSMENT verdict: Concerns found. Read the findings before you rely on this target.
FULL_ASSESSMENT layers_run: ['install_gate', 'surface']
FULL_ASSESSMENT summary: {'total_findings': 18, 'by_severity': {'high': 2, 'medium': 9, 'low': 7}}
SURFACE FINDINGS (first 3):
  - [high/console_exposure_check] Agent console appears exposed at the fixture /console
  - [high/secret_scan] Possible hardcoded secret in the fixture app.js
  - [medium/header_check] Content Security Policy header missing
SECRET LEAK CHECK: no planted secret value appears in the combined verdict output
```

The target site was the Bulwark throwaway fixture on
127.0.0.1 with a planted fake AWS shaped key, a planted fake
password assignment, an exposed source map, one open API
route, an agent console page, and no security headers. The
folder was the fixture package above. A second full_assessment
run in the Citadel suite added a canary alert log with one
touch and returned layers_run install_gate, surface, and
canary, with a critical canary finding in the combined list.
The leak check searched the full JSON of the verdict for the
planted fake key, the planted fake password, and the fixture
package's planted secret value: none of them appears.

## Honest gaps

1. The server speaks stdio only. The Trust server's SDK shell
   also offers a streamable HTTP transport; Citadel trades
   that away so the whole suite stays standard library only
   and provable end to end with no install step. An operator
   who needs HTTP can run Trust and Bulwark side by side.
2. The Sigma rules in detection/ are validated as structure
   and syntax only and have not been run inside a live SIEM.
   Carried over from Bulwark, unchanged.
3. The surface checks use fixed route, port, and marker
   inventories (22 routes, four console ports). A renamed
   console or an unusual layout can slip past. Carried over
   from Bulwark, unchanged.
4. A pin manifest without the signing key is self sealing,
   not signed: its digests catch a rewritten file table, but
   someone who can rewrite the whole manifest can recompute
   them. The HMAC form, with a key only the operator holds,
   is the strong form, and the manifest belongs somewhere the
   pinned tool cannot reach either way.
5. The recheck diff keys findings by layer, check, and a
   stable title. A finding whose identifying detail changes
   when the code is edited (a secret that moves to a new line
   while staying in the file) can read as one fixed plus one
   new instead of one moved. The counts stay honest; the
   wording of the diff is the limit.
6. The Docker image was not built in this environment (no
   Docker here). The image is a straight copy of this repo
   with no install step, and the parent's Glama build test is
   the image check, the same caveat as the other flagships.
