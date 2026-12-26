import type { VaultIcon, VaultView } from '../api';
import { Tile } from '../kit/visual';
import { vaultColor } from './model';

export const VAULT_ICONS: Record<VaultIcon, { glyph: string; label: string }> = {
  home: { glyph: 'vault.home', label: 'Home' },
  briefcase: { glyph: 'vault.work', label: 'Briefcase' },
  people: { glyph: 'vault.family', label: 'People' },
  server: { glyph: 'vault.servers', label: 'Server' },
  plane: { glyph: 'vault.travel', label: 'Plane' },
  vault: { glyph: 'nav.vault', label: 'Vault' }
};

export const vaultIcon = (vault: VaultView) => VAULT_ICONS[vault.icon].glyph;

export function VaultTile({ vault, size = 20 }: { vault: VaultView; size?: number }) {
  return <Tile glyph={vaultIcon(vault)} color={vault.personal ? 'blue' : vaultColor(vault.id)} size={size} />;
}
