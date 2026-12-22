import '../../design/tokens/tokens.css';
import './theme.css';
import '../../design/prototypes/shared/base.css';
import '../../design/prototypes/shared/vault.css';
import '../../design/prototypes/shared/flows.css';
import '../../design/prototypes/shared/security.css';
import '../../design/prototypes/shared/share.css';
import './app.css';
import './flows/stage.css';
import './vault/vault.css';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { startAppearance } from './kit/theme';
import { ICON_SET } from './kit/visual';

document.documentElement.dataset.iconSet = ICON_SET.id;
startAppearance();
addEventListener('contextmenu', event => {
  if (!(event.target as HTMLElement).closest('input, textarea, .listbox, .nav-row')) event.preventDefault();
});

createRoot(document.getElementById('root') as HTMLElement).render(
  <StrictMode>
    <App />
  </StrictMode>
);
