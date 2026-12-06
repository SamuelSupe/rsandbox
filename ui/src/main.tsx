import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import './index.css';
import { ThemeProvider } from './state/theme';
import { I18nProvider } from './state/i18n';
import { ObservabilityProvider } from './state/observability';
import { AuthProvider } from './state/auth';
import { PollingProvider } from './state/polling';
import { ToastProvider } from './state/toast';
import { App } from './App';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <BrowserRouter basename="/ui">
      <I18nProvider>
        <ThemeProvider>
          <ObservabilityProvider>
            <ToastProvider>
              <AuthProvider>
                <PollingProvider>
                  <App />
                </PollingProvider>
              </AuthProvider>
            </ToastProvider>
          </ObservabilityProvider>
        </ThemeProvider>
      </I18nProvider>
    </BrowserRouter>
  </StrictMode>,
);
