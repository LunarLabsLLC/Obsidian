import type { ReactNode } from 'react';
import type { ItemSummary } from '../api';

interface Picture {
  back: string;
  front: string;
  art?: ReactNode;
}

const FOLD = 'M0 0h64v23C42 44 25 28 0 49Z';

const LETTERS: Picture[] = [
  { back: '#28478b', front: '#365fc0' },
  { back: '#403476', front: '#5c4d98' },
  { back: '#155768', front: '#217084' },
  { back: '#3d445d', front: '#5c6484' }
];

const KINDS: [RegExp, Picture][] = [
  [
    /^(e?mail|webmail|gmail|outlook|hotmail|proton|protonmail|fastmail|yahoo|inbox)$/,
    {
      back: '#2750cc',
      front: '#5088ff',
      art: (
        <>
          <path fill="#cadfff" d="M11 21a5 5 0 0 1 5-5h32a5 5 0 0 1 5 5v22a5 5 0 0 1-5 5H16a5 5 0 0 1-5-5Z" />
          <path fill="#edf6ff" d="M12 46 32 29l20 17q-1 2-5 2H17q-4 0-5-2" />
          <path fill="#2750cc" d="m11 21 21 10 21-10v3L35 37q-3 2-6 0L11 24Z" />
          <path fill="#fff" d="M11 20q1-4 5-4h32q4 0 5 4L35 33q-3 2-6 0Z" />
        </>
      )
    }
  ],
  [
    /^(git|github|gitlab|gitea|forgejo|codeberg|bitbucket|forge|sourcehut)$/,
    {
      back: '#242335',
      front: '#403c51',
      art: (
        <>
          <path
            d="M24 20 12 32l12 12m16-24 12 12-12 12"
            fill="none"
            stroke="#fff"
            strokeWidth="5"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <path d="m36 14-8 36" fill="none" stroke="#ffb061" strokeWidth="5" strokeLinecap="round" />
        </>
      )
    }
  ],
  [
    /^(shop|store|market|amazon|ebay|etsy|shopify|aliexpress)$/,
    {
      back: '#af4308',
      front: '#e96924',
      art: (
        <>
          <path fill="#fff" d="M17 21h30l3 28H14z" />
          <path d="M25 25v-6a7 7 0 0 1 14 0v6" fill="none" stroke="#fff" strokeWidth="4" />
          <path d="M25 32a7 7 0 0 0 14 0" fill="none" stroke="#c45013" strokeLinecap="round" strokeWidth="3.5" />
        </>
      )
    }
  ],
  [
    /^(.*bank|banking|bankof.*|paypal|revolut|monzo|wise|chase|hsbc|barclays)$/,
    {
      back: '#036653',
      front: '#13997e',
      art: <path fill="#fff" d="m32 11 21 11v3H11v-3zM13 46h38v5H13zm4-18h6v15h-6zm12 0h6v15h-6zm12 0h6v15h-6z" />
    }
  ],
  [
    /^(works?|workspace|workday)$/,
    {
      back: '#6540af',
      front: '#8965de',
      art: (
        <>
          <path fill="#fff" d="M12 18h10l9 27H21zm40 0H42l-9 27h10z" />
          <path fill="#d3c6ff" d="m32 14 6 10-6 12-6-12z" />
        </>
      )
    }
  ],
  [
    /^(tv|video|streaming|stream|netflix|youtube|twitch|hulu|disneyplus|vimeo)$/,
    { back: '#a52732', front: '#d8454f', art: <path fill="#fff" d="M22 14 50 32 22 50Z" /> }
  ]
];

export function pictureOf(host: string | null) {
  const words = (host ?? '').toLowerCase().split(/[.-]/);
  return KINDS.findIndex(([pattern]) => words.some(word => pattern.test(word)));
}

export function letterPair(host: string | null, title: string) {
  let hash = 0;
  for (const char of (host || title).toLowerCase()) hash = (hash * 31 + (char.codePointAt(0) ?? 0)) >>> 0;
  return hash % LETTERS.length;
}

export function LoginPicture({ item }: { item: Pick<ItemSummary, 'title'> & { host?: string | null } }) {
  const host = item.host ?? null;
  const { back, front, art }: Picture = KINDS[pictureOf(host)]?.[1] ?? LETTERS[letterPair(host, item.title)];
  return (
    <svg viewBox="0 0 64 64" aria-hidden="true">
      <path fill={back} d="M0 0h64v64H0z" />
      <path fill={front} d={FOLD} />
      {art ?? (
        <text x="32" y="45" fill="#fff" fontSize="36" fontWeight="680" textAnchor="middle">
          {([...item.title.trim()][0] ?? '?').toUpperCase()}
        </text>
      )}
    </svg>
  );
}
