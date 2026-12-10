import { expect, test } from 'bun:test';

Object.assign(globalThis, { window: globalThis });
const { regroup } = await import('./controls');
const { formatAccountId } = await import('../api');
const { formatSecretKey } = await import('../flows/SecretKeyField');

function edit(
  previous: string,
  value: string,
  at: number,
  inputType: string,
  format: (value: string) => string = formatAccountId
) {
  let caret = -1;
  const target = {
    value,
    selectionStart: at,
    setSelectionRange: (start: number | null) => {
      caret = start ?? -1;
    }
  };
  return [regroup({ target, nativeEvent: { inputType } as unknown as Event }, previous, format), caret];
}

test('the caret stays after the characters that were before it', () => {
  expect(edit('abcd ef12', 'ab9cd ef12', 3, 'insertText')).toEqual(['ab9c def1 2', 3]);
  expect(edit('3f9a 1c0e 597d 42a8', '3f9a 1c0e 57d 42a8', 11, 'deleteContentBackward')).toEqual([
    '3f9a 1c0e 57d4 2a8',
    11
  ]);
  expect(edit('3f9a 1c0e 57d4 2a8', '3f9a 1c0e 5b7d4 2a8', 12, 'insertText')).toEqual(['3f9a 1c0e 5b7d 42a8', 12]);
  expect(edit('ABCD', 'ABCDE', 5, 'insertText', formatSecretKey)).toEqual(['ABCD-E', 6]);
  expect(edit('', 'S1-BACJ-SSMC-HCMQ-Y413-V3SD-2NBZ-MQ09-F270', 42, 'insertFromPaste', formatSecretKey)).toEqual([
    'BACJ-SSMC-HCMQ-Y413-V3SD-2NBZ-MQ09-F270',
    39
  ]);
});

test('a delete next to a separator removes the character beyond it', () => {
  expect(edit('abcd ef12', 'abcdef12', 4, 'deleteContentBackward')).toEqual(['abce f12', 3]);
  expect(edit('abcd ef12', 'abcdef12', 4, 'deleteContentForward')).toEqual(['abcd f12', 4]);
  expect(edit('ABCD-EFGH', 'ABCDEFGH', 4, 'deleteContentBackward', formatSecretKey)).toEqual(['ABCE-FGH', 3]);
  expect(edit('abcd ef12', 'abcd gef12', 6, 'insertText')).toEqual(['abcd ef12', 4]);
});
