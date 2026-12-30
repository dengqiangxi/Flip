import React from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { installGlobalInputHygiene } from './lib/inputHygiene';
import './styles/app.css';
import './styles/design-2035.css';
import './styles/workbench.css';
import './styles/hosts.css';
import './styles/hosts-rows.css';
import './styles/hosts-inspector.css';
import './styles/resources.css';
import './styles/operations.css';
import './styles/transfers.css';
import './styles/preferences.css';

installGlobalInputHygiene();

interface ErrorBoundaryState {
  error: Error | null;
}

class RootErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo): void {
    console.error('[flip] Uncaught UI render error:', error, info.componentStack);
  }

  render() {
    if (this.state.error) {
      return (
        <div
          style={{
            height: '100vh',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: 24,
            background: 'var(--ui-bg, #0d1117)',
            color: 'var(--ui-text, #e6edf3)',
            fontFamily: 'var(--font-sans, -apple-system, sans-serif)',
          }}
        >
          <div style={{ maxWidth: 520, width: '100%' }}>
            <h3 style={{ margin: '0 0 8px' }}>flip UI encountered a rendering error</h3>
            <pre
              style={{
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
                padding: 12,
                borderRadius: 8,
                background: 'rgba(239, 68, 68, 0.12)',
                border: '1px solid rgba(239, 68, 68, 0.35)',
                fontSize: 12,
                fontFamily: 'var(--font-mono, monospace)',
                margin: '0 0 14px',
              }}
            >
              {this.state.error.message}
            </pre>
            <button
              type="button"
              className="btn-primary"
              onClick={() => window.location.reload()}
            >
              Reload UI
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

createRoot(document.getElementById('root')!).render(
  <RootErrorBoundary>
    <App />
  </RootErrorBoundary>,
);
