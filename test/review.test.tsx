import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it } from 'vitest';

import { ReviewQueue } from '../src/ReviewQueue';
import { FindingsStore, StoreError, fingerprint } from '../src/store';

let store: FindingsStore;
let runId: string;

function seed(over: Partial<Parameters<FindingsStore['recordFinding']>[1]> = {}) {
  return store.recordFinding(runId, {
    rule: 'sql.injection',
    severity: 'blocker',
    path: 'src/api/query.ts',
    line: 42,
    detail: 'user input is concatenated into a query',
    ...over,
  });
}

beforeEach(() => {
  store = new FindingsStore();
  runId = store.recordRun('acme/api', 'abc123', 1_000).id;
});

// -------------------------------------------------------- evidence integrity

describe('findings are evidence', () => {
  it('exposes no way to change a finding after it is recorded', () => {
    // If the text can change, "the agent found X" becomes unfalsifiable.
    const finding = seed();
    const keys = Object.keys(store) as string[];
    expect(keys).not.toContain('updateFinding');
    expect(store.getFinding(finding.id).detail).toBe(
      'user input is concatenated into a query',
    );
  });

  it('derives status from the event history rather than a stored field', () => {
    // The audit trail and the current state are the same data read two ways,
    // so they cannot disagree.
    const finding = seed();
    expect(store.statusOf(finding.id)).toBe('new');

    store.review(finding.id, 'accepted', 'ada');
    expect(store.statusOf(finding.id)).toBe('accepted');
    expect(store.historyOf(finding.id)).toHaveLength(1);
  });

  it('keeps every decision, including reversals', () => {
    const finding = seed();
    store.review(finding.id, 'dismissed', 'ada', 'false positive on a test fixture');
    store.review(finding.id, 'reopened', 'bo');

    const history = store.historyOf(finding.id);
    expect(history.map((e) => e.action)).toEqual(['dismissed', 'reopened']);
    expect(history[0]!.note).toContain('test fixture');
  });

  it('records who made each decision', () => {
    const finding = seed();
    store.review(finding.id, 'accepted', 'ada');
    expect(store.historyOf(finding.id)[0]!.actor).toBe('ada');
  });

  it('refuses an anonymous decision', () => {
    const finding = seed();
    expect(() => store.review(finding.id, 'accepted', '')).toThrow(StoreError);
  });

  it('refuses a dismissal with no reason', () => {
    // The one decision nobody can audit later, and the one most worth auditing.
    const finding = seed();
    expect(() => store.review(finding.id, 'dismissed', 'ada')).toThrow(/requires a reason/);
  });
});

describe('status transitions', () => {
  it('rejects an impossible transition', () => {
    const finding = seed();
    store.review(finding.id, 'dismissed', 'ada', 'not applicable');
    expect(() => store.review(finding.id, 'accepted', 'bo')).toThrow(/cannot accepted/);
  });

  it('allows reopening a fixed finding', () => {
    // "Fixed" is a claim the next run either confirms or contradicts.
    const finding = seed();
    store.review(finding.id, 'fixed', 'ada');
    store.review(finding.id, 'reopened', 'ci');
    expect(store.statusOf(finding.id)).toBe('new');
  });

  it('allows accepting then marking fixed', () => {
    const finding = seed();
    store.review(finding.id, 'accepted', 'ada');
    store.review(finding.id, 'fixed', 'ada');
    expect(store.statusOf(finding.id)).toBe('fixed');
  });
});

// ------------------------------------------------------------ fingerprinting

describe('fingerprints', () => {
  it('ignores the line number', () => {
    // A finding that moved four lines because someone added an import is not a
    // new finding.
    expect(fingerprint('r', 'a.ts', 'detail')).toBe(fingerprint('r', 'a.ts', 'detail'));
  });

  it('distinguishes different rules on the same line', () => {
    expect(fingerprint('r1', 'a.ts', 'd')).not.toBe(fingerprint('r2', 'a.ts', 'd'));
  });

  it('deduplicates within a run', () => {
    // One problem found by two code paths is one problem.
    const first = seed();
    const second = seed({ line: 99 });
    expect(second.id).toBe(first.id);
    expect(store.findingsForRun(runId)).toHaveLength(1);
  });
});

describe('previously dismissed findings', () => {
  it('does not resurface across runs', () => {
    // Re-presenting a dismissed finding every run is how review fatigue starts,
    // and a fatigued reviewer dismisses in bulk without reading.
    const first = seed();
    store.review(first.id, 'dismissed', 'ada', 'intentional in the fixture');

    const secondRun = store.recordRun('acme/api', 'def456', 2_000).id;
    store.recordFinding(secondRun, {
      rule: 'sql.injection',
      severity: 'blocker',
      path: 'src/api/query.ts',
      line: 46,
      detail: 'user input is concatenated into a query',
    });

    expect(store.previouslyDismissed(secondRun)).toHaveLength(1);
    expect(store.queueForRun(secondRun)).toHaveLength(0);
  });

  it('still shows a genuinely new finding in the same run', () => {
    const first = seed();
    store.review(first.id, 'dismissed', 'ada', 'known');

    const secondRun = store.recordRun('acme/api', 'def456', 2_000).id;
    store.recordFinding(secondRun, {
      rule: 'sql.injection', severity: 'blocker', path: 'src/api/query.ts',
      line: 46, detail: 'user input is concatenated into a query',
    });
    store.recordFinding(secondRun, {
      rule: 'secrets.hardcoded', severity: 'blocker', path: 'src/config.ts',
      line: 3, detail: 'an api key appears in source',
    });

    expect(store.queueForRun(secondRun).map((f) => f.rule)).toEqual(['secrets.hardcoded']);
  });
});

describe('queue ordering', () => {
  it('puts blockers first', () => {
    store.recordFinding(runId, { rule: 'style', severity: 'info', path: 'b.ts', line: 1, detail: 'x' });
    store.recordFinding(runId, { rule: 'perf', severity: 'warning', path: 'c.ts', line: 1, detail: 'y' });
    seed();

    expect(store.queueForRun(runId).map((f) => f.severity)).toEqual([
      'blocker', 'warning', 'info',
    ]);
  });

  it('excludes findings already decided', () => {
    const finding = seed();
    store.review(finding.id, 'accepted', 'ada');
    expect(store.queueForRun(runId)).toHaveLength(0);
  });
});

describe('validation', () => {
  it('rejects a finding against an unknown run', () => {
    expect(() =>
      store.recordFinding('run-nope', {
        rule: 'r', severity: 'info', path: 'a.ts', line: 1, detail: 'd',
      }),
    ).toThrow(/unknown run/);
  });

  it('rejects a run with no commit', () => {
    expect(() => store.recordRun('acme/api', '', 0)).toThrow(StoreError);
  });
});

// ------------------------------------------------------------------ the UI

describe('ReviewQueue', () => {
  it('shows the evidence without requiring a click', () => {
    // A reviewer who cannot see the evidence approves whatever is in front of
    // them.
    seed();
    render(<ReviewQueue store={store} runId={runId} actor="ada" />);
    expect(screen.getByText(/concatenated into a query/)).toBeInTheDocument();
    expect(screen.getByText('src/api/query.ts:42')).toBeInTheDocument();
  });

  it('announces the queue size', () => {
    seed();
    render(<ReviewQueue store={store} runId={runId} actor="ada" />);
    expect(screen.getByRole('status')).toHaveTextContent('1 finding to review');
  });

  it('says so when nothing is new', () => {
    render(<ReviewQueue store={store} runId={runId} actor="ada" />);
    expect(screen.getByRole('status')).toHaveTextContent(/nothing new/i);
  });

  it('accepts a finding and removes it from the queue', async () => {
    const user = userEvent.setup();
    seed();
    render(<ReviewQueue store={store} runId={runId} actor="ada" />);

    await user.click(screen.getByRole('button', { name: 'Accept' }));
    expect(screen.getByRole('status')).toHaveTextContent(/nothing new/i);
  });

  it('refuses a dismissal with no reason and says why', async () => {
    const user = userEvent.setup();
    seed();
    render(<ReviewQueue store={store} runId={runId} actor="ada" />);

    await user.click(screen.getByRole('button', { name: 'Dismiss' }));
    expect(screen.getByRole('alert')).toHaveTextContent(/requires a reason/);
    // The finding is still there, not silently swallowed.
    expect(screen.getByText(/concatenated into a query/)).toBeInTheDocument();
  });

  it('dismisses once a reason is given', async () => {
    const user = userEvent.setup();
    const finding = seed();
    render(<ReviewQueue store={store} runId={runId} actor="ada" />);

    await user.type(screen.getByLabelText(/reason/i), 'test fixture, intentional');
    await user.click(screen.getByRole('button', { name: 'Dismiss' }));

    expect(store.statusOf(finding.id)).toBe('dismissed');
    expect(store.historyOf(finding.id)[0]!.note).toBe('test fixture, intentional');
  });

  it('tells the reviewer what was hidden and why', async () => {
    const first = seed();
    store.review(first.id, 'dismissed', 'ada', 'known');

    const secondRun = store.recordRun('acme/api', 'def', 2_000).id;
    store.recordFinding(secondRun, {
      rule: 'sql.injection', severity: 'blocker', path: 'src/api/query.ts',
      line: 46, detail: 'user input is concatenated into a query',
    });

    render(<ReviewQueue store={store} runId={secondRun} actor="bo" />);
    expect(screen.getByTestId('suppressed-note')).toHaveTextContent(/dismissed in an earlier run/);
  });

  it('labels each finding for a screen reader', () => {
    seed();
    render(<ReviewQueue store={store} runId={runId} actor="ada" />);
    const item = screen.getByRole('listitem', { name: 'sql.injection in src/api/query.ts' });
    expect(within(item).getByRole('button', { name: 'Accept' })).toBeInTheDocument();
  });
});
