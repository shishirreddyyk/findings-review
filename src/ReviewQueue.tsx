import { useMemo, useState } from 'react';

import type { Finding, FindingsStore, Severity } from './store';

/**
 * The surface a reviewer works through.
 *
 * The design constraint: a reviewer who cannot see the evidence will approve
 * whatever is in front of them. So the finding's detail, file and line are
 * always visible rather than behind a disclosure, and dismissing requires a
 * typed reason - the one decision that is worthless without one.
 */

export interface ReviewQueueProps {
  store: FindingsStore;
  runId: string;
  actor: string;
  onDecision?: (findingId: string) => void;
}

const SEVERITY_LABEL: Record<Severity, string> = {
  blocker: 'Blocker',
  warning: 'Warning',
  info: 'Info',
};

export function ReviewQueue({ store, runId, actor, onDecision }: ReviewQueueProps) {
  const [version, setVersion] = useState(0);
  const [dismissNote, setDismissNote] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);

  const queue = useMemo(() => store.queueForRun(runId), [store, runId, version]);
  const suppressed = useMemo(
    () => store.previouslyDismissed(runId),
    [store, runId, version],
  );

  const decide = (finding: Finding, action: 'accepted' | 'dismissed' | 'fixed') => {
    try {
      store.review(finding.id, action, actor, dismissNote[finding.id] ?? '');
      setError(null);
      setVersion((v) => v + 1);
      onDecision?.(finding.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'could not record that decision');
    }
  };

  return (
    <section aria-label="Review queue">
      <h2>Findings to review</h2>

      <p role="status" aria-live="polite">
        {queue.length === 0
          ? 'Nothing new in this run.'
          : `${queue.length} finding${queue.length === 1 ? '' : 's'} to review`}
      </p>

      {suppressed.length > 0 && (
        <p data-testid="suppressed-note">
          {suppressed.length} finding{suppressed.length === 1 ? '' : 's'} hidden — dismissed
          in an earlier run.
        </p>
      )}

      {error && <p role="alert">{error}</p>}

      <ul>
        {queue.map((finding) => (
          <li key={finding.id} aria-label={`${finding.rule} in ${finding.path}`}>
            <h3>{finding.rule}</h3>
            <p>
              <span>{SEVERITY_LABEL[finding.severity]}</span>
              {' · '}
              <code>
                {finding.path}:{finding.line}
              </code>
            </p>
            {/* Always visible. A reviewer who cannot see the evidence approves
                whatever is in front of them. */}
            <p>{finding.detail}</p>

            <label htmlFor={`note-${finding.id}`}>Reason (required to dismiss)</label>
            <input
              id={`note-${finding.id}`}
              value={dismissNote[finding.id] ?? ''}
              onChange={(e) =>
                setDismissNote((notes) => ({ ...notes, [finding.id]: e.target.value }))
              }
            />

            <button type="button" onClick={() => decide(finding, 'accepted')}>
              Accept
            </button>
            <button type="button" onClick={() => decide(finding, 'fixed')}>
              Mark fixed
            </button>
            <button type="button" onClick={() => decide(finding, 'dismissed')}>
              Dismiss
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
