# monitor-collector

The host-side collector for Monitor, Backbar's operational and security
evidence. It runs as root on a timer, reads the host's own measurements and
the scaffold's evidence files, and publishes a bounded, sanitised snapshot
folder that the Monitor app mounts read-only. Monitor never reads anything
else.

The collector is a single Go binary that uses the standard library only. It
never talks to the Docker socket, runs no other programs and opens no network
connection.

## What it reads

| Evidence | Source on a server | Published as |
|---|---|---|
| Memory, swap, CPU and load | `/proc/meminfo`, `/proc/stat`, `/proc/loadavg` | `summary.json`, `history.json` |
| Disk and inode use | `statfs` on each configured path | `summary.json`, by the disk's label only |
| Containers and app memory | the cgroup v2 tree, and the Compose labels in Docker's `config.v2.json` | `services.json`, by the app's allowlisted name only |
| Each app's version, declaration and limits | the image's `org.opencontainers.image.revision` and `org.vps-app-kit.declaration` labels and its image ID in `config.v2.json`; the memory and process limits, read-only root, no-new-privileges and dropped capabilities in `hostconfig.json` | `services.json`, per app |
| Evidence records | a folder of `backbar.evidence/1` and `backbar.cost/1` records the operator places (`records_dir`): drills, benchmarks, costs, the availability checker's history, security claims | `records/index.json` and `records/<id>.json` |
| The weekly CIS scan | `/var/lib/vps-notify/cis-scan/results.xml` (`vps-cis-scan`), or a `make cis-scan` report folder | `assurance/cis-host/<run_id>.json` |
| The CIS exception register | `ansible/cis/rule-map.tsv` and `exception-groups.tsv` in the deployed scaffold | each excepted rule's register section and title |
| Expected scan results | `/usr/local/lib/vps-scaffold/cis/expected-results.tsv` | an expected failure as an accepted exception |
| Live-state checks | the output of `scripts/cis/live-state.sh`, saved to a file | `assurance/live-state/<run_id>.json` |
| Conformance | `/var/lib/vps-conformance/last.json` (`vps-conformance --notify`) | `assurance/conformance/<run_id>.json` |
| Deploys | `/var/lib/vps-deploy/history` and the deploy journal, exported as JSON by the unit | `deployments.json` |
| Backup freshness | `/var/lib/vps-backup/success/<service>` | `summary.json`, only when the operator publishes it |

Traffic (request rate, latency and errors from Caddy's access log) is not
collected yet. The snapshot says so, with the status `not measured`, rather
than showing a number.

## What it publishes

A snapshot is a folder of JSON files, written under a temporary name and
renamed into place, after which a `current` link is renamed over the old
one. A reader sees either the old snapshot or the new one, never half of
each. The newest five snapshots are kept.

```text
<out_dir>/
  current -> snapshots/2026-12-06T10-00-00Z
  snapshots/2026-12-06T10-00-00Z/
    manifest.json            every file with its SHA-256 and size
    summary.json             live measurement
    history.json             live measurement: 1 h raw, 24 h at 5 min, 7 d at 1 h
    services.json            live measurement, per allowlisted app
    deployments.json         deployment record
    assurance/index.json     assurance index: every suite, including those not yet checked
    assurance/<suite>/<run_id>.json   live assurance run
    records/index.json       evidence records, when records_dir is set
    records/<id>.json        one backbar.evidence/1 or backbar.cost/1 record
```

A Monitor that predates `records/` refuses a snapshot holding it, so update
Monitor before setting `records_dir`.

Every file carries `"schema": "backbar.monitor.run/1"` and a `kind`, and holds
one kind of evidence only. The manifest carries
`"schema": "backbar.monitor.manifest/1"`.

- **Values never stand in for gaps.** A metric has a `value` only when its
  `status` is `measured`. Otherwise the value is `null` and the status is
  `unavailable` (the source could not be read), `not measured` (nothing on
  the host measures it yet) or `not published` (the operator has not chosen
  to publish it), with a reason.
- **Units and times are explicit.** Memory is in MiB, CPU is the busy share
  of all cores together over a stated window, and every value has its
  measurement time and source.
- **Results keep six separate categories:** pass, fail, error, not checked,
  not applicable and accepted exception. An accepted exception keeps its
  underlying result and names its register section. A score is published
  only as a numerator and a denominator, with what was left out.
- **A run is immutable.** When a source is rewritten with the same
  completion time, the run collected later is listed as the newest.
- **Run IDs.** A run's ID is the suite, its completion time and the
  start of its source's SHA-256, so the same source always gives the same
  run. Runs are kept for a year, up to 26 per suite, and older ones are
  marked superseded.
- **The last attempt is kept apart from the last success.** A source that is
  oversized or malformed is refused, the index records the refusal with a
  fixed reason, and the last successful run stays published.
- **`deployed_match`** is false when the tailoring or the applied scaffold
  changed after the scan began, so the run may not describe the host as it
  is now.

## Sanitising

Every field is built from an allowlist; a field the collector does not know
is never copied. Scanner messages, target names and addresses, paths,
settings found, check details and container metadata other than the Compose
project and service labels stay on the host.

Before anything is written, every string in every file passes a leak check:
no IPv4 or IPv6 address, no absolute host path (benchmark titles may name
standard paths such as `/etc/passwd`), nothing shaped like a credential or
an email address, and none of this host's own identifiers: its hostname,
interface addresses, machine ID and the names of accounts with a UID of
1000 or more. A failure refuses the whole snapshot, and the previous one
stays published. The scaffold's role accounts (`deploy`, `admin`) and the
cloud image's `ubuntu` account are named in public documentation and are
listed in `generic_accounts`, so the check allows them.

### Per-app detail

Each app's row names its version (the image's source revision and image ID,
each cut to 12 characters, and only when `publish.release_ids` is set), when
its main container last started, its limits, and the allowlisted part of its
declaration: the data class, the outside hosts it may call, whether it sends
mail (never the mail server), and how many roles, member groups, public
paths and webhooks it declares (never their names or paths). A declaration
that is not schema 1, names another app, or lists an outside host that is
not a plain DNS name is refused whole. A limit the configuration does not
set is `not set`, with no value. Nothing else in `config.v2.json` or
`hostconfig.json` (the environment, mounts, ports, other labels) is read.

### Evidence records

Each file in `records_dir` holds one record. A record is decoded strictly
(an unknown field, or a key in the wrong case, refuses it), checked against
its format's rules (missing is never zero, a pass or fail carries proof,
counts agree with the outcome, a gap has a reason, a cost not recorded has
no amount, nothing in the future), and passed through the leak check. A
record that fails is refused alone and counted in the index, never named.
Two files with one ID are both refused. The formats are defined in the
examples repository's `evidence/` folder.

## Bounds

| Input | Limit |
|---|---|
| A scan's `results.xml` | 64 MiB, 5,000 rules |
| A register TSV | 2 MiB |
| `last.json` | 1 MiB |
| Live-state output | 64 KiB, 200 checks |
| The deploy journal export | 8 MiB |
| Containers | 300 |
| A container's `hostconfig.json` | 256 KiB |
| An app's declaration label | 64 KiB, 20 outside hosts |
| Evidence records | 200 records, 64 KiB each |
| One published file | 2 MiB |
| One snapshot | 16 MiB, 400 files |

## Cost

`make measure` runs the collector ten times in a Linux container against
Docker's real `/proc`, cgroup tree and container metadata, with
`RESULTS=<results.xml>` to parse a full scan. Measured on 2026-12-07 with a
9 MB `make cis-scan` result, on an 8-core arm64 Docker Desktop VM:

| Run | CPU | Peak memory | Wall time |
|---|---|---|---|
| First run (parses the scan, samples CPU over one second) | about 250 ms | about 10 MiB | about 1.3 s |
| Each later run (sources unchanged) | 45 to 85 ms | 7.8 MiB | 60 to 300 ms |

At one run every 30 seconds, that is under 0.3 per cent of one core. Each
snapshot also publishes the previous run's own cost, from `getrusage`, so
Monitor shows the collector's overhead beside what it measures. These
figures still need repeating on the reference VPS.

## Installing on a server

The `deploy/` folder holds the systemd unit and timer and an example
configuration. The unit runs in the background slice at idle priority, with
`MemoryMax=64M`, no network and write access to its two folders only. The
Monitor app mounts `/var/lib/backbar-monitor/public` read-only. Nothing in
this repository is deployed yet; the scaffold (Machine) is where the unit and
its configuration will live.

## The owner's decisions (2026-12-07)

1. Each CIS rule's ID, title and result are public, including failing
   rules, because anyone can run the same scan. Scanner messages, paths and
   settings stay on the host.
2. The demonstration publishes backup age and release identifiers, so the
   example configuration sets `publish.backup_age` and
   `publish.release_ids`. A server that leaves them out of its
   configuration publishes neither.

Still open: whether the live-state checks run on a timer on the
demonstration host. Today they run in the post-provision smoke test and
`make cis-scan` only, so the collector reads a saved copy.

## Commands

| Command | What it does |
|---|---|
| `make test` | Vets for macOS and Linux and runs the tests with the race detector |
| `make lint` | gofmt, staticcheck, govulncheck, and the checks that the collector uses the standard library only and runs no programs |
| `make ci` | Everything above, then the Linux builds. Run it before every push. |
| `make measure` | Measures the collector's own cost (needs Docker) |

## Licence

MIT, held by Eamonn Upperton.
