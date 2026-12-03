import { type ReactNode, useState } from 'react';
import { Tile } from '../kit/visual';
import { TYPES } from './model';

export function TypePicker({ ids, onChoose }: { ids: string[]; onChoose: (id: string) => void }) {
  const [filter, setFilter] = useState('');
  const [active, setActive] = useState(0);
  const q = filter.trim().toLowerCase();
  const shown = ids.filter(id => TYPES[id].label.toLowerCase().includes(q));
  const options: ReactNode[] = [];
  let group = '';
  shown.forEach((id, index) => {
    const type = TYPES[id];
    if (!q && type.group !== group) {
      group = type.group;
      options.push(
        <div key={`g-${group}`} className="menu__label" role="presentation">
          {group}
        </div>
      );
    }
    options.push(
      <div
        key={id}
        id={`type-${id}`}
        className={index === active ? 'picker__option is-active' : 'picker__option'}
        role="option"
        aria-selected={index === active}
        tabIndex={-1}
        onClick={() => onChoose(id)}
      >
        <Tile glyph={type.icon} color={type.color} size={20} />
        <span>{type.label}</span>
      </div>
    );
  });
  return (
    <>
      <div className="picker__search">
        <input
          className="input"
          type="text"
          role="combobox"
          aria-expanded="true"
          aria-controls="types"
          aria-autocomplete="list"
          aria-label="Search item types"
          aria-activedescendant={shown[active] ? `type-${shown[active]}` : undefined}
          placeholder="Search types"
          autoComplete="off"
          autoFocus
          value={filter}
          onChange={event => {
            setFilter(event.target.value);
            setActive(0);
          }}
          onKeyDown={event => {
            const next = (
              { ArrowDown: active + 1, ArrowUp: active - 1, Home: 0, End: shown.length - 1 } as Record<string, number>
            )[event.key];
            if (next !== undefined && shown.length) {
              event.preventDefault();
              const to = (next + shown.length) % shown.length;
              setActive(to);
              document.getElementById(`type-${shown[to]}`)?.scrollIntoView({ block: 'nearest' });
            } else if (event.key === 'Enter' && shown[active]) {
              event.preventDefault();
              onChoose(shown[active]);
            }
          }}
        />
      </div>
      <div id="types" className="picker__list" role="listbox" aria-label="Item types">
        {options}
        {!shown.length && <div className="picker__empty">No item type matches "{filter}".</div>}
      </div>
    </>
  );
}
