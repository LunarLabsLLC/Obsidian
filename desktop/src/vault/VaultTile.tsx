import type { VaultView } from '../api';
import { Tile } from '../kit/visual';
import { vaultColor } from './model';

export function VaultTile({ vault, size = 20 }: { vault: VaultView; size?: number }) {
  return (
    <Tile
      glyph={vault.personal ? 'vault.home' : 'nav.vault'}
      color={vault.personal ? 'blue' : vaultColor(vault.id)}
      size={size}
    />
  );
}
