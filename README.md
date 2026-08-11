# findings-review

The surface and data model for reviewing agent findings: what an agent reported,
what a human decided, and why.

**26 tests, React + TypeScript.**

## Findings are evidence, so they are append-only

If the text of a finding can change after the fact, *"the agent found X"*
becomes unfalsifiable — someone reads a dismissed finding six weeks later with
no way to know whether it said that at the time.

So a finding is written once and never updated. What changes is the **review
decision about it**, stored as its own append-only sequence. The current status
is *derived* from those events rather than stamped onto the finding, which means
the audit trail and the current state are the same data read two ways and cannot
disagree.

```
runs(id, repo, commit_sha, started_at)
findings(id, run_id, fingerprint, rule, severity, path, line, detail)
review_events(id, finding_id, action, actor, note, created_at)
```

In Postgres the append-only part would be enforced with a revoke on UPDATE
rather than trusted to the application.

## Fingerprints deliberately ignore the line number

A finding that moved four lines because someone added an import is not a new
finding. Treating it as one means a reviewer who dismissed something on Monday
sees it again on Tuesday — and starts dismissing everything without reading.

**That failure mode is the one worth designing against.** A fatigued reviewer
clearing the queue in bulk is worse than no queue, because it looks like it is
working. So previously dismissed findings are suppressed across runs, and the UI
says how many were hidden and why rather than hiding them silently.

## Dismissing requires a reason

It is the one decision nobody can audit later, and the one most worth auditing.
The store rejects a dismissal with an empty note, and the UI surfaces that as an
error rather than failing quietly.

Every decision records who made it. An anonymous review event is refused.

## The evidence is always visible

A reviewer who cannot see the evidence approves whatever is in front of them, so
the detail, file and line render inline rather than behind a disclosure. Each
finding is labelled for a screen reader with its rule and path.

## Running it

```bash
npm install
npm run typecheck
npm test
```

## Scope

The store is in-memory with the Postgres schema documented above, because the
interesting parts are the immutability model and the fingerprinting, and both
are easier to trust without a database in the way. Swapping in a real client
changes one file.

**Prisma is not used here.** Its engine binaries were not reachable in the
environment this was built in, and a schema file I could not execute is not
evidence of anything. The relational modelling and the append-only constraint
are the transferable parts.
