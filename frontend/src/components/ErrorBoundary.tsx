import React from 'react';

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, ErrorBoundaryState> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, message: error.message || 'Unexpected rendering error' };
  }

  render(): React.ReactNode {
    if (this.state.hasError) {
      return (
        <main id="main-content" className="main-content" tabIndex={-1}>
          <div className="alert alert-danger" role="alert">
            <h2>Application Error</h2>
            <p>{this.state.message}</p>
          </div>
        </main>
      );
    }
    return this.props.children;
  }
}
