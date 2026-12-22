import { FOLD, loginPicture } from '../../../design/pictures';
import type { ItemSummary } from '../api';

export function LoginPicture({ item }: { item: Pick<ItemSummary, 'title'> & { host?: string | null } }) {
  const { back, front, art, letter } = loginPicture(item.host ?? null, item.title);
  return (
    <svg viewBox="0 0 64 64" aria-hidden="true">
      <path fill={back} d="M0 0h64v64H0z" />
      <path fill={front} d={FOLD} />
      {art?.map(shape => <path key={shape.d} {...shape} />) ?? (
        <text x="32" y="45" fill="#fff" fontSize="36" fontWeight="680" textAnchor="middle">
          {letter}
        </text>
      )}
    </svg>
  );
}
