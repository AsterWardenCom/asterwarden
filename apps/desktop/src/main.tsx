import React from 'react';
import ReactDOM from 'react-dom/client';
import { App } from './App';
import './index.css';

class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  { error: Error | null }
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (this.state.error) {
      const isDev = Boolean((import.meta as unknown as { env?: { DEV?: boolean } }).env?.DEV);
      return (
        <div className="h-full w-full flex flex-col items-center justify-center p-8 bg-slate-950 text-slate-100 text-center space-y-4">
          <div className="text-base font-bold text-rose-400">界面渲染遇到异常</div>
          <pre className="max-w-xl p-4 rounded-xl bg-slate-900 border border-slate-800 text-xs text-left overflow-auto text-slate-300">
            {this.state.error.message}
            {isDev && this.state.error.stack ? `\n${this.state.error.stack}` : ''}
          </pre>
          <button
            onClick={() => window.location.reload()}
            className="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold cursor-pointer"
          >
            重新加载界面
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </React.StrictMode>,
);
