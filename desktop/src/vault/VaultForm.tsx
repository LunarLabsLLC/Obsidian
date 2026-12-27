import { useState } from 'react';
import { api, errorText, type VaultIcon, type VaultView } from '../api';
import { FieldError } from '../kit/controls';
import { Icon } from '../kit/visual';
import { VAULT_ICONS } from './VaultTile';

export function VaultForm({
  vault,
  close,
  onSaved
}: {
  vault?: VaultView;
  close: () => void;
  onSaved: (id: string) => void;
}) {
  const [name, setName] = useState(vault?.name ?? '');
  const [icon, setIcon] = useState<VaultIcon>(vault?.icon ?? 'vault');
  const [error, setError] = useState('');
  const save = async () => {
    const wanted = name.trim();
    if (!wanted) return setError('Give the vault a name.');
    try {
      let id = vault?.id;
      if (vault)
        await api.editVault(vault.id, wanted === vault.name ? null : wanted, icon === vault.icon ? null : icon);
      else id = await api.createVault(wanted, icon);
      close();
      if (id) onSaved(id);
    } catch (failure) {
      setError(errorText(failure));
    }
  };
  return (
    <form
      id="vault-form"
      className="stack stack--16 name-form"
      noValidate
      onSubmit={event => {
        event.preventDefault();
        void save();
      }}
    >
      <div className="field">
        <label className="field__label" htmlFor="vault-name">
          Name
        </label>
        <input
          id="vault-name"
          className="input"
          type="text"
          autoFocus
          placeholder="For example, Side project"
          aria-invalid={Boolean(error) || undefined}
          value={name}
          onChange={event => {
            setName(event.target.value);
            setError('');
          }}
        />
        {error && <FieldError>{error}</FieldError>}
      </div>
      <div className="field">
        <span className="field__label" id="vault-icon-label">
          Icon
        </span>
        <div className="icon-picker" role="radiogroup" aria-labelledby="vault-icon-label">
          {(Object.keys(VAULT_ICONS) as VaultIcon[]).map(id => (
            <label key={id}>
              <input
                type="radio"
                name="vault-icon"
                aria-label={VAULT_ICONS[id].label}
                checked={icon === id}
                onChange={() => setIcon(id)}
              />
              <Icon name={VAULT_ICONS[id].glyph} size={20} />
            </label>
          ))}
        </div>
      </div>
    </form>
  );
}
