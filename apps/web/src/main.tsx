import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './styles/index.css';
import './styles/workspace.css';
import { AudienceProvider } from './lib/audience';
import { App } from './App';

const rootEl = document.getElementById('root');
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <AudienceProvider>
        <App />
      </AudienceProvider>
    </StrictMode>,
  );
}
