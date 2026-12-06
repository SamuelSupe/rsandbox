import React from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

interface State {
  error: Error | null;
}

export class ErrorBoundary extends React.Component<
  { children: React.ReactNode; resetKey?: string },
  State
> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidUpdate(prevProps: { children: React.ReactNode; resetKey?: string }) {
    if (this.state.error && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ error: null });
    }
  }

  componentDidCatch(error: Error) {
    console.error('UI ErrorBoundary caught:', error);
  }

  render() {
    if (this.state.error) {
      return (
        <div
          role="alert"
          className="surface-card rounded-xl p-8 text-center text-xs space-y-3 border-rose-500/35 max-w-lg mx-auto my-8"
        >
          <AlertTriangle className="mx-auto h-7 w-7 text-rose-500" />
          <div className="text-sm font-semibold">Something went wrong in this panel</div>
          <p className="font-mono text-[11px] text-rose-700 dark:text-rose-300 break-words">
            {this.state.error.message}
          </p>
          <button
            type="button"
            onClick={() => this.setState({ error: null })}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 font-medium text-white hover:bg-emerald-500 cursor-pointer"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Recover
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
