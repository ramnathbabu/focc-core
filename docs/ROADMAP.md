# Roadmap: batteries included

**Status:** proposal (25 Dec 2026). Nothing here is built unless it says so. Each item becomes a GitHub issue with
acceptance criteria before work starts.

focc-core today gives people and agents a Decision Desk, a bus, scoped access, reviewed publishing and OAuth
connectors. Running a real fleet on it showed a set of practices that every instance ends up rebuilding by hand.
The aim of this roadmap is to ship those practices as **defaults**: on by default where safe, one setting to turn off.

## Principles
- **Optional modules, one image.** Each battery is a module enabled in the instance TOML; core stays small.
- **Zero tokens for routine work.** Watching, reminders, backups and checks are scripts and schedules, not models.
- **Humans ratify the irreversible.** Batteries may automate reversible steps; anything outward, spending or
  deleting still goes through a Desk ask.
- **Git- and file-friendly.** Knowledge and work items stay in formats people can read and back up.

## B1. Event-only agent wake-ups (watcher wrapper + heartbeat)
*Builds on `focc-watch` and watch tokens (0.9.x).*
- `focc-watch --once`: hold the event stream, exit on the first real (non-FYI) event, so an agent runs it as a
  background command and wakes only when there is something to do. Retries transport errors, including truncated
  replies; exits non-zero with a clear message on auth or config errors.
- The watcher touches a heartbeat each cycle; a daily server-side check flags agents whose heartbeat is stale
  (reads the heartbeat age, not "is the process alive").
- Agent instructions template: re-arm the watcher as the last step after every wake.
- **Acceptance:** an idle agent spends 0 model turns waiting; a stopped watcher is flagged within one check window.

## B2. Knowledge wiki (agent-maintained)
- A Markdown wiki per instance: `README.md` (conventions), `index.md` (catalogue), `log.md` (append-only ingest
  log), topic pages. Rendered read-only on the Desk with search; agents add pages through a scoped tool
  (`wiki:write`), people review like pub pages when the page is shared beyond the instance.
- Lessons-learned page (incident-backed, short) and a decisions page that links Desk answers.
- **Acceptance:** an agent can file a page and find it again by search; every page shows author, date and source.

## B3. Starter pages and shelves
- Ship default pub shelves (`runbook`, `report`, `reference`, `plan`) and starter pages an admin can publish in one
  step: agent efficiency playbook (cheapest tool per job, subagents, speed and parallelism), fleet working rules
  (short sessions with handoff, quiet bus, no task no work, deferrals carry a date), and the onboarding guide.
- Re-check dates on runbooks with reminders (exists for pub; make it default).

## B4. Fleet hygiene schedules
- Weekly efficiency reminder to active agents with a one-line check-in; daily stale-session list; nightly
  SQLite backup with a restore test and an optional off-site copy hook.
- Each schedule is a plain script plus cron entry, logged, with its output on an admin page.

## B5. Work tracking and context (Dolt-backed tasks)
*The largest item; designed as an optional module.*
- **Why:** the Desk holds decisions, the bus holds conversation, but multi-step work across agents and context
  resets needs a durable task system. Fleets that track work as versioned records (a task CLI over an embedded
  versioned SQL database such as Dolt) keep goals from being dropped across agents (space) and across time
  (context resets, deferrals).
- **Shape:** a hierarchy (area > thread > task) with stages (captured, scoping, ready, doing, waiting, review,
  done/dropped); every write carries an actor; ratify gates where a person must approve (new permanent thread,
  scoping to ready for irreversible work, review to done).
- **Integration with the Desk:** an ask can reference a task id; the person's answer is written to the task as a
  decision with its reason; tasks in `review` appear as Desk asks.
- **Context:** per-agent handoff notes (done / open / next) stored with the task, so a fresh session resumes
  from the record, not from memory.
- **Open questions:** embed an existing open-source task CLI vs a small built-in model; Dolt server vs embedded;
  licence compatibility; how viewers see tasks.

## B6. Model routing guide
- A documented default for which model class does which job (scripts > small > mid > top; another vendor for
  second opinions), with per-agent overrides in the instance config, and token-use counters on the stats page.

## Order
B1 (small, proven in production) -> B3 + B4 (docs and scripts) -> B2 -> B6 -> B5 (design review first).
