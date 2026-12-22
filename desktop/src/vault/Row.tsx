import type { ItemSummary } from '../api';
import { Icon, Status, Tile } from '../kit/visual';
import { type Finding, isFair, severity } from '../security/model';
import { typeOf } from './model';
import { LoginPicture } from './pictures';

export function ItemTile({
  item,
  size = 28
}: {
  item: Pick<ItemSummary, 'kind' | 'title'> & { host?: string | null };
  size?: number;
}) {
  const type = typeOf(item.kind);
  return item.kind === 'login' ? (
    <Tile size={size}>
      <LoginPicture item={item} />
    </Tile>
  ) : (
    <Tile glyph={type.icon} color={type.color} size={size} />
  );
}

export function Row({
  item,
  selected,
  active,
  flash,
  finding
}: {
  item: ItemSummary;
  selected: boolean;
  active: boolean;
  flash?: string;
  finding?: Finding;
}) {
  return (
    <div
      className={active ? 'row is-active' : 'row'}
      role="option"
      id={`item-${item.handle}`}
      aria-selected={selected}
      data-id={item.handle}
    >
      <span className="row__check" aria-hidden="true" />
      <ItemTile item={item} size={40} />
      <span className="row__body">
        <span className="row__title">{item.title}</span>
        <span className={flash ? 'row__sub ident row__sub--flash' : 'row__sub ident'}>
          {flash ?? (item.sub || typeOf(item.kind).label)}
        </span>
      </span>
      <span className="row__meta">
        {finding && !item.trashed && !isFair(finding) && (
          <Status
            kind={severity(finding.check)}
            label={finding.check === 'breached' ? 'Breached' : finding.check === 'reused' ? 'Reused' : 'Weak'}
          />
        )}
        {item.favourite && (
          <span className="row__marker">
            <Icon name="action.favourite" size={14} filled />
            <span className="sr-only">Favorite</span>
          </span>
        )}
      </span>
    </div>
  );
}
