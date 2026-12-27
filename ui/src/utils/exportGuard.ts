import type { Step, StepIssue } from '../types/pipeline';

interface ExportState {
    input: string;
    steps: readonly Step[];
    issues: readonly StepIssue[];
    engineError: string | null;
    /** Whether the output on screen was produced from the current input and steps. */
    isCurrent: boolean;
}

/**
 * Why the output must not be exported yet, or null when it is safe.
 *
 * The exported file is named "redacted", so it may only be written when every enabled step has
 * really run on the current input.
 */
export const exportBlocker = ({ input, steps, issues, engineError, isCurrent }: ExportState): string | null => {
    if (!input) return 'Add some input first';
    if (!steps.some((step) => step.enabled)) return 'Add or turn on a step first';
    if (engineError) return 'The last run failed';
    if (!isCurrent) return 'Still processing';
    if (issues.some((issue) => issue.severity === 'error')) return 'Fix the step marked in red first';
    return null;
};
