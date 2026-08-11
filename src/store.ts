/**
 * The data model for agent findings, runs, and review decisions.
 *
 * One rule shapes everything: **a finding is evidence, and evidence cannot be
 * edited.** If the text of a finding can change after the fact, "the agent
 * found X" becomes unfalsifiable — someone reads a dismissed finding six weeks
 * later and has no way to know whether it said that at the time.
 *
 * So findings are append-only. What *can* change is the review decision about
 * them, and that is stored as a separate, also append-only, sequence of events.
 * The current status is derived from those events rather than stamped onto the
 * finding, which means the question "who dismissed this and why" always has an
 * answer.
 *
 * The schema this mirrors:
 *
 *   runs(id, repo, commit_sha, started_at, finished_at)
 *   findings(id, run_id, fingerprint, rule, severity, path, line, detail)
 *   review_events(id, finding_id, action, actor, note, created_at)
 *
 * with a unique index on findings(run_id, fingerprint) and review_events
 * ordered by created_at. Postgres would enforce the append-only part with a
 * revoke on UPDATE rather than trusting the application.
 */

export type Severity = 'blocker' | 'warning' | 'info';
export type ReviewAction = 'accepted' | 'dismissed' | 'reopened' | 'fixed';
export type FindingStatus = 'new' | 'accepted' | 'dismissed' | 'fixed';

export class StoreError extends Error {}

export interface Run {
  readonly id: string;
  readonly repo: string;
  readonly commitSha: string;
  readonly startedAt: number;
}

export interface Finding {
  readonly id: string;
  readonly runId: string;
  /**
   * Content hash identifying "the same problem" across runs.
   *
   * Deliberately excludes the line number. A finding that moves down four lines
   * because someone added an import is not a new finding, and treating it as
   * one is how a reviewer who dismissed something on Monday sees it again on
   * Tuesday — and starts dismissing everything without reading.
   */
  readonly fingerprint: string;
  readonly rule: string;
  readonly severity: Severity;
  readonly path: string;
  readonly line: number;
  readonly detail: string;
}

export interface ReviewEvent {
  readonly id: string;
  readonly findingId: string;
  readonly action: ReviewAction;
  readonly actor: string;
  readonly note: string;
  readonly createdAt: number;
}

export function fingerprint(rule: string, path: string, detail: string): string {
  // Line-independent on purpose, per the note above. A real implementation
  // would hash; this stays readable so a test failure is diagnosable.
  return `${rule}::${path}::${detail.trim().toLowerCase()}`;
}

const TERMINAL: Record<FindingStatus, ReadonlySet<ReviewAction>> = {
  new: new Set<ReviewAction>(['accepted', 'dismissed', 'fixed']),
  accepted: new Set<ReviewAction>(['fixed', 'dismissed']),
  dismissed: new Set<ReviewAction>(['reopened']),
  // A fixed finding can be reopened, because "fixed" is a claim that the next
  // run either confirms or contradicts.
  fixed: new Set<ReviewAction>(['reopened']),
};

const STATUS_AFTER: Record<ReviewAction, FindingStatus> = {
  accepted: 'accepted',
  dismissed: 'dismissed',
  fixed: 'fixed',
  reopened: 'new',
};

export class FindingsStore {
  private readonly runs = new Map<string, Run>();
  private readonly findings = new Map<string, Finding>();
  private readonly events: ReviewEvent[] = [];
  private nextId = 1;

  private id(prefix: string): string {
    return `${prefix}-${this.nextId++}`;
  }

  recordRun(repo: string, commitSha: string, startedAt: number): Run {
    if (!repo || !commitSha) {
      throw new StoreError('a run needs a repo and a commit');
    }
    const run: Run = { id: this.id('run'), repo, commitSha, startedAt };
    this.runs.set(run.id, run);
    return run;
  }

  /**
   * Records a finding. Returns the existing one if this run already has it.
   *
   * Deduplicated within a run because an agent that reports the same issue from
   * two code paths has found one problem, and a review queue that lists it
   * twice costs the reviewer twice.
   */
  recordFinding(
    runId: string,
    input: Omit<Finding, 'id' | 'runId' | 'fingerprint'>,
  ): Finding {
    if (!this.runs.has(runId)) {
      throw new StoreError(`unknown run: ${runId}`);
    }
    const print = fingerprint(input.rule, input.path, input.detail);

    const existing = [...this.findings.values()].find(
      (f) => f.runId === runId && f.fingerprint === print,
    );
    if (existing) return existing;

    const finding: Finding = { id: this.id('find'), runId, fingerprint: print, ...input };
    this.findings.set(finding.id, finding);
    return finding;
  }

  getFinding(findingId: string): Finding {
    const finding = this.findings.get(findingId);
    if (!finding) throw new StoreError(`unknown finding: ${findingId}`);
    return finding;
  }

  /**
   * Records a review decision.
   *
   * The finding itself is never touched. Status is derived from the event
   * sequence, so the audit trail cannot disagree with the current state — they
   * are the same data read two ways.
   */
  review(findingId: string, action: ReviewAction, actor: string, note = ''): ReviewEvent {
    this.getFinding(findingId);
    if (!actor) {
      throw new StoreError('a review decision must record who made it');
    }

    const current = this.statusOf(findingId);
    if (!TERMINAL[current].has(action)) {
      throw new StoreError(`cannot ${action} a finding that is ${current}`);
    }
    if (action === 'dismissed' && !note.trim()) {
      // A dismissal without a reason is the one decision nobody can audit
      // later, and it is the decision most worth auditing.
      throw new StoreError('dismissing a finding requires a reason');
    }

    const event: ReviewEvent = {
      id: this.id('evt'),
      findingId,
      action,
      actor,
      note,
      createdAt: Date.now() + this.events.length,
    };
    this.events.push(event);
    return event;
  }

  statusOf(findingId: string): FindingStatus {
    const last = this.historyOf(findingId).at(-1);
    return last ? STATUS_AFTER[last.action] : 'new';
  }

  historyOf(findingId: string): ReviewEvent[] {
    return this.events
      .filter((e) => e.findingId === findingId)
      .sort((a, b) => a.createdAt - b.createdAt);
  }

  findingsForRun(runId: string): Finding[] {
    return [...this.findings.values()].filter((f) => f.runId === runId);
  }

  /**
   * Findings in this run that a reviewer already dismissed in an earlier one.
   *
   * The queue's job is to show a reviewer what is new. Re-presenting a
   * previously dismissed finding on every run is how review fatigue starts, and
   * a fatigued reviewer dismisses in bulk without reading — at which point the
   * queue is worse than nothing because it looks like it is working.
   */
  previouslyDismissed(runId: string): Finding[] {
    const dismissedPrints = new Set(
      [...this.findings.values()]
        .filter((f) => f.runId !== runId && this.statusOf(f.id) === 'dismissed')
        .map((f) => f.fingerprint),
    );
    return this.findingsForRun(runId).filter((f) => dismissedPrints.has(f.fingerprint));
  }

  /** What the reviewer should actually be shown: blockers first, then new. */
  queueForRun(runId: string): Finding[] {
    const suppressed = new Set(this.previouslyDismissed(runId).map((f) => f.id));
    const order: Record<Severity, number> = { blocker: 0, warning: 1, info: 2 };

    return this.findingsForRun(runId)
      .filter((f) => !suppressed.has(f.id) && this.statusOf(f.id) === 'new')
      .sort((a, b) => order[a.severity] - order[b.severity] || a.path.localeCompare(b.path));
  }
}
