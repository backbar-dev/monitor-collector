# monitor-collector

monitor-collector is a shared service of Backbar, a platform that lets small organisations run small, secure and inexpensive apps built largely with AI help. It is the host-side half of Monitor, the component that reads and shows evidence, and any Backbar instance may run it.
[How it fits together](https://github.com/backbar-dev/machine/blob/main/design-docs/how-it-fits-together.md) describes the whole platform.

The host-side collector for Monitor, Backbar's operational and security
evidence. It runs as root on a timer, reads the host's own measurements and
the scaffold's evidence files, and publishes a bounded, sanitised snapshot
folder that the Monitor app mounts read-only. Monitor never reads anything
else.

The collector is a single Go binary that uses the standard library only. It
never talks to the Docker socket, runs no other programs and opens no network
connection.

Read the [Backbar engineering handbook](https://github.com/backbar-dev/engineering) for the shared workflow. With [Induction](https://github.com/backbar-dev/cli) installed, run `backbar guide monitor` and `backbar guide engineering`.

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
| Lynis and Docker host benchmark | the folder of Machine's weekly host audit; read only while `publish.details` is on | `assurance/lynis/<run_id>.json`, `assurance/docker-host/<run_id>.json` |
| Container policy and SSH audit | the same folder: Machine's check of each running container, and ssh-audit's report; read only while `publish.details` is on | `assurance/container-policy/<run_id>.json`, one row for each container and check, and `assurance/ssh/<run_id>.json`, without the keys' fingerprints |
| The gateway's tests | a file with GitHub's checks of one commit of Interlock (`gateway_checks`), shown only while that commit runs here, and marked `tested_on: GitHub` | `assurance/gateway/<run_id>.json` |
| What each check asks for | the release's `ansible/cis/catalogue` (`catalogue`), only with `publish.details` | `catalogue/<suite>.json` |
| Live-state checks | the output of `scripts/cis/live-state.sh`, saved to a file | `assurance/live-state/<run_id>.json` |
| Conformance | `/var/lib/vps-conformance/last.json` (`vps-conformance --notify`) | `assurance/conformance/<run_id>.json` |
| Deploys | `/var/lib/vps-deploy/history`, the deploy engine's own record of each deploy in `/var/lib/vps-deploy/journal`, and the deploy log, exported as JSON by the unit | `deployments.json` |
| Backup freshness | `/var/lib/vps-backup/success/<service>` | `summary.json`, only when the operator publishes it |

| Scheduled jobs | the scaffold's job records, `/var/lib/vps-notify/job-results/<unit>.json`, for backups, backup checks, restore drills, host maintenance, security updates and the scans | `timeline.json` |
| Interventions | the scaffold's interventions ledger, `/var/lib/vps-notify/interventions.jsonl` (Machine #330), when it exists | `timeline.json`, by time and kind only |
| Requests | Caddy's JSON access log (`caddy_access_log`), read from where the last run stopped | `traffic.json` and the summary's request figures |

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
    timeline.json            operational timeline: deploys, scheduled jobs, interventions, app updates
    traffic.json             live measurement: requests, errors and latency per app
    system.json, packages.json, updates.json, jobs.json, vulnerabilities.json
                             only with publish.details; the manifest lists them in
                             optional_files
    catalogue/<suite>.json   what each check of a suite asks for, why, and how Machine
                             meets it; optional in the same way
    records/index.json       evidence records (status "not configured" without records_dir)
    records/<id>.json        one backbar.evidence/1 or backbar.cost/1 record
```

A Monitor that predates `records/`, `timeline.json` and `traffic.json`
refuses a snapshot holding them, so update Monitor before this collector.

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
settings found, check details (unless `publish.details` is on) and container metadata other than the Compose
project and service labels stay on the host.

Before anything is written, every string in every file passes a leak check:
no IPv4 or IPv6 address, no absolute host path (benchmark titles may name
standard paths such as `/etc/passwd`), nothing shaped like a credential or
an email address, and none of this host's own identifiers: its hostname,
interface addresses, machine ID and the names of accounts with a UID of
1000 or more. A failure refuses the whole snapshot, and the previous one
stays published. The scaffold's role accounts (`deploy`, `admin`) and the
cloud image's `ubuntu` account are named in public documentation and are
listed in `generic_accounts`, so the check allows them. The check also allows a
server's short name that is a word of letters alone, such as `server`, or part of
the name of one of Machine's jobs, because the published texts have such words
on every server.

### Per-app detail

Each app's row names its version (the image's source revision and image ID,
each cut to 12 characters, and only when `publish.release_ids` is set), when
its main container last started, its limits, and the allowlisted part of its
declaration: the data class, the outside hosts it may call, whether it sends
mail (never the mail server), and how many roles, member groups, public
paths and webhooks it declares (never their names or paths). When the app's main
container (the Compose service named after the app) is stopped, the
declaration reads "not running", with `last_seen`, when it stopped; another
service's container never supplies an app's declaration. A declaration
that is not schema 1, names another app, or lists an outside host that is
not a plain DNS name is refused whole. A limit the configuration does not
set is `not set`, with no value. Nothing else in `config.v2.json` or
`hostconfig.json` (the environment, mounts, ports, other labels) is read.

### Signed-identity mode

An app built on Circuit from its C7 release prints, from its
healthcheck, one line `gateway-assertion=<off|warn|enforce>`: the mode its
router uses to check the sign-in service's signed identity. Docker keeps a
healthcheck's results in memory, and its own file of a container goes on
saying "starting", so the collector never reads health from that file. With
`publish.details` on, Machine's recorder asks Docker every few minutes and
leaves each running container's health, and that one line when the newest
healthcheck printed exactly one, in `status.json`. Nothing else of the output
is recorded.

`health` and `identity_check` are null with a reason (`health_reason`,
`identity_reason`) when there is no record, when the record is older than two
readings and five minutes, when Docker did not answer, and when the container
has been replaced or started again since. A report of the mode older than 15
minutes is not shown either. A check that failed still reports the mode, since
the line describes the router, not the health of the app.

### Evidence records

Each file in `records_dir` holds one record. A record is decoded strictly
(an unknown field, or a key in the wrong case, refuses it), checked against
its format's rules (missing is never zero, a pass or fail carries proof,
counts agree with the outcome, a gap has a reason, a cost not recorded has
no amount, nothing in the future), and passed through the leak check. A
record that fails is refused alone and counted in the index, never named.
Two files with one ID are both refused. The formats are defined in the
examples repository's `evidence/` folder.

`external_records_dir`, when set, is a second folder that holds one file,
`availability.json`, with an ID starting `external.` (a prefix no operator record may use), written by Machine's availability-fetch role from an
independent availability checker's history. The collector reads only that
file there, and accepts it only as an evidence record with the topic
`availability`, a source of kind `external`, no category and no `supersedes`; any other file in that
folder is refused, so the folder can never carry a security claim or a
cost. A missing folder means the fetcher has not run, which is no records,
not an error. An external record whose ID an operator record already has is refused, and the operator record stays. A folder that exists but cannot be read is counted as refused. The
collector itself still has no network access: the fetching is done by a
separate, sandboxed job.

### The operational timeline

Each run reads the deploy history, the allowlisted job records and the
interventions ledger, and keeps each event once in the private state, so an
event outlives the single record it came from. Only derived values are kept
or published: the kind, the outcome, the time, an allowlisted app name, a
release prefix when release identifiers are published, and a fixed sentence
for a failure chosen by systemd's result. A job's own failure text and the
ledger's person, detail and boot ID are never read into the state. A
failure, roll-back or hold is kept for 400 days; other events for 30 days.
Consecutive successes of one kind on one UTC day are merged into one event
with a count; a failure is never merged. An app update is recorded when an
app's image revision changes between runs. Without the ledger, the source
reads "not recorded". An intervention's ID is a keyed hash of its line, under
a key kept only in the private state, so rotating the ledger never lists one
twice and the ID cannot be worked back to the person. A ledger over 4 MiB is
read from its last 4 MiB, and the source says older entries were not read.

### Requests

Only four fields of each log line are decoded: `ts`, `request.host`,
`status` and `duration`. The address, path, query, headers and user name are
never kept or published. Each request is counted in its app's five-minute
bucket (a host on no app's list counts as other), with client errors,
server errors and a latency histogram whose edges are 1, 2, 5, 10, 20, 50,
100, 200, 300, 500, 750, 1000, 2000, 5000 and 10000 ms; a quantile is the
upper edge of its bucket. Seven days are kept.

Every published figure is a sum of published hour cells. A cell is one
app's requests in one complete UTC hour, and it is final once the reader has
caught up with the log at least a minute after the hour ended. An app's
cell is published when it holds at least the low-volume threshold (default
10, at least 5); the cells under it, and requests to unlisted hosts, make
up other's cell, published on the same rule; the total is the published
cells only. The 1h view is the last complete hour, the 24h view the last 24
complete hours, and the 7d view the last seven complete UTC days, each day
the sum of that key's published hours. Because every figure is built from
the same published cells, neither two snapshots nor two views can be
subtracted to give a count below the threshold, and nothing of the
incomplete hour is published. A line over 16 KiB, a line with an
unparseable time, and lines older than seven days or ahead of the clock are
skipped and counted. The log must be a regular file; it is opened without
following links and without blocking. The cursor follows a renamed log, as
Caddy rotates it.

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
| Evidence records | 200 records, 64 KiB each, also once encoded |
| A job record | 16 KiB |
| The interventions ledger | 4 MiB, 4 KiB a line |
| The proxy's log | 16 MiB read a run, 16 KiB a line |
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

Stored runs are linked from the last
snapshot and no longer read each time. Compared in one container on
2026-12-29, on a busy computer, with a 9 MB scan, 760 packages, 300 days of
apt's history and 480 vulnerabilities (the least CPU of twelve later runs;
only the proportions carry over to another computer):

| Version | One stored scan | 25 stored scans | Peak memory |
|---|---|---|---|
| Before `publish.details` existed | 319 ms | 2,478 ms | 15 to 18 MiB |
| `publish.details` off | 163 ms | 139 ms | 15 to 16 MiB |
| `publish.details` on | 222 ms | 225 ms | 15 to 16 MiB |

At one run every 30 seconds, that is under 0.3 per cent of one core. Each
snapshot also publishes the previous run's own cost, from `getrusage`, so
Monitor shows the collector's overhead beside what it measures. These
figures still need repeating on the reference VPS.

## Installing on a server

The `deploy/` folder holds the systemd unit and timer and an example
configuration. The unit runs in the background slice at idle priority, with
`MemoryMax=64M`, no network and write access to its two folders only. The
Monitor app mounts `/var/lib/backbar-monitor/public` read-only. The scaffold's
`monitor-collector` role (Machine) installs a pinned release with
the same unit and timer, off unless the inventory turns it on.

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

[MIT](LICENSE), held by Eamonn Upperton.

### Containers outside the catalogue

The `other` group in `services.json` combines containers outside the configured
project or service list. It includes the running and total counts, combined
memory of running containers and, when the group has members, sums of the
restart and out-of-memory counters. Membership can change between samples.
These counters describe the current group and cannot establish how many
events occurred since the last sample. Names and identifiers stay private.
Older snapshots omit the total and both counters.
The memory kill counter covers running containers only. If any running
member lacks a readable counter the aggregate is unavailable. With no
running members it is unmeasured.

### Fully public demo hosts

Set `publish.all_containers` to true only on a host whose entire inventory
is public. Every sample adds current Compose services and standalone Docker
containers to the configured catalogue. Replicas share one row. Stopped
containers remain visible until removed. Configured entries retain their
titles and host mappings. Discovered entries disappear when removed.
Names outside the configured project and standalone names get a short
suffix to keep links distinct. This option defaults to false. Publishing
release identifiers is a separate choice.

### Publishing the details

`publish.details` shows how the server is built, updated and hardened. It is
false by default, and it turns `all_containers` and `release_ids` on.

| File | What it holds | Source |
|---|---|---|
| `system.json` | the operating system, kernel, Docker, Caddy and OpenSSH versions, the applied Machine release, a waiting restart, how updates are installed | `os-release`, distro-info, dpkg's status, `/run/reboot-required`, Machine's records |
| `packages.json` | every installed package, its version and origin, and any waiting update | dpkg's status, and what apt said (`packages.json`) |
| `updates.json` | each set of package changes, who made it and how it ended, and each app's change of image | `/var/log/apt/history.log*`, and Machine's image record |
| `jobs.json` | each scheduled job, how its last run ended and its next run, and the services that have failed | Machine's `status.json` and its job records |
| `vulnerabilities.json` | the known vulnerabilities in the running images | Trivy's findings, as Machine records them |

The checks also show what they found (`detail`), each CIS rule its section and
severity, each exception its reason, each suite what changed since the run
before, and each app its containers with their images, hardening and health.
The summary gains the server's network traffic, the number of addresses that
fail2ban keeps out, and the number of failed services.

A job's `last_result` is `succeeded`, `failed`, `skipped` or `not recorded`. A
job is `skipped` when systemd did not start it because a condition of its own
was not met. That is no failure, and the timeline lists it as `recorded`. A job
that has several timers is listed once.

The evidence record `access-daily` holds the SSH bans of the last whole UTC day,
also in bins of four hours, and the failed SSH sign-ins that fail2ban found. A
record of the operator's with that ID takes its place.

Each suite also has the texts of its checks in `catalogue/<suite>.json`. They
come with the Machine release, are the same on every server, and are linked from
one snapshot to the next. Their `source.notice` has to be shown with them. The
rules that Machine leaves out of the scan are listed there under `left_out` with
the reason. They were not checked, so they have no result and are in no count.
The texts explain paths and settings, so of the leak check only the server's own
names and addresses apply to them; a file that names one is held back. A name of
letters alone, such as an account called `web`, does not count there, because the
public text has that word on every server.

Some checks are met only with one of Machine's settings. The release's text then
has `needs` and `when_off`, and `settings` in the configuration says whether the
setting is on. The published file has neither field: `met_by` is `switched off`
where it is off, and null where the configuration does not say.

`change` compares a result by its `service` and its `id`, and each of its rows
has the `service` in the form that `results[]` has it. A check that moves to
`left_out` is not listed as removed.

A container's check that the server's owner accepts is an `accepted_exception`,
and one that could not be carried out is `not_checked`.

An app's `purpose`, `backup` and `identity` are the words of the server's
inventory. `applies` is null when the inventory does not say.

The collector still starts no program. What only a program can tell (apt,
systemctl, fail2ban, Trivy) Machine's `vps-monitor-record` writes to
`/var/lib/backbar-monitor/host-records`, from jobs that already run. A record
that is missing reads "not measured", and a fact that is missing is null and
named in the file's `missing` list.

Each field has a strict format, and a value that does not fit is left out.
apt's command lines and the account that asked for a change are never
published; only who made the change is worked out from them:
`unattended-upgrades`, `machine`, `person` or `unknown`. A version may look
like an IPv4 address (1.2.3.4), so the leak check accepts one in the version
and image tag fields alone, when the whole value is a version. The server's
own addresses, read from the first process's network files, are refused there
too. A
file that fails the check is replaced by one that says so, and the rest of
the snapshot is published.

A file whose sources have not changed since the last run is linked from the
last snapshot, not built again. The details are built again once a day, and
everything after a change of version, settings or the server's own names and
addresses.
