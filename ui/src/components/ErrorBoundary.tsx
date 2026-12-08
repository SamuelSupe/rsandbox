import React from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import { Btn } from './ui';

export class ErrorBoundary extends React.Component<{ children: React.ReactNode; resetKey?: string }, { error: Error | null }> {
  state: { error: Error | null } = { error: null };
  static getDerivedStateFromError(error: Error) { return { error }; }
  componentDidUpdate(prev: { resetKey?: string }) {
    if (this.state.error && prev.resetKey !== this.props.resetKey) this.setState({ error: null });
  }
  componentDidCatch(error: Error) { console.error('UI ErrorBoundary caught:', error); }
  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div role="alert" className="surface-card rounded-xl p-8 text-center text-xs space-y-3 border-rose-500/35 max-w-lg mx-auto my-8">
        <AlertTriangle className="mx-auto h-7 w-7 text-rose-500" />
        <div className="text-sm font-semibold">Something went wrong in this panel</div>
        <p className="font-mono text-[11px] text-rose-700 dark:text-rose-300 break-words">{this.state.error.message}</p>
        <Btn variant="primary" size="md" onClick={() => this.setState({ error: null })}><RefreshCw className="h-3.5 w-3.5" /> Recover</Btn>
      </div>
    );
  }
}
