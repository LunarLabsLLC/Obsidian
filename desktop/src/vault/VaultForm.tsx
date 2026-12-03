import { useState } from 'react';
import { api, errorText } from '../api';
import { FieldError } from '../kit/controls';
import { Tile } from '../kit/visual';

export function VaultForm({ close, onCreated }: { close: () => void; onCreated: (id: string) => void }) {
  const [name, setName] = useState('');
  const [error, setError] = useState('');
  const save = async () => {
    if (!name.trim()) return setError('Give the vault a name.');
    try {
      const id = await api.createVault(name.trim());
      close();
      onCreated(id);
    } catch (failure) {
      setError(errorText(failure));
    }
  };
  return (
    <form
      id="vault-form"
      className="stack stack--16"
      noValidate
      onSubmit={event => {
        event.preventDefault();
        void save();
      }}
    >
      <div className="cluster cluster--12">
        <Tile glyph="nav.vault" color="blue" size={40} />
        <span className="t-title-sm truncate">{name || 'New vault'}</span>
      </div>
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
    </form>
  );
}
