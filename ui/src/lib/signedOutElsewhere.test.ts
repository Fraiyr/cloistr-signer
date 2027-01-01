import { describe, expect, it } from 'vitest';
import { signedOutElsewhere } from './signedOutElsewhere';

const USER = 'signer:user';
const alice = JSON.stringify({ id: 'alice' });
const bob = JSON.stringify({ id: 'bob' });

describe('signedOutElsewhere', () => {
  it('follows a sign-out of the account shown here', () => {
    expect(signedOutElsewhere({ key: USER, oldValue: alice, newValue: null }, USER, 'alice')).toBe(true);
    expect(signedOutElsewhere({ key: null, oldValue: null, newValue: null }, USER, 'alice')).toBe(true);
  });
  it.each([
    ['another account signed out', { key: USER, oldValue: bob, newValue: null }, 'alice'],
    ['the stored user changed', { key: USER, oldValue: alice, newValue: bob }, 'alice'],
    ['the token alone went', { key: 'signer:token', oldValue: 'x', newValue: null }, 'alice'],
    ['nobody is shown', { key: USER, oldValue: alice, newValue: null }, null],
    ['the stored user is unreadable', { key: USER, oldValue: '{', newValue: null }, 'alice'],
  ])('stays when %s', (_name, e, shown) => {
    expect(signedOutElsewhere(e, USER, shown)).toBe(false);
  });
});
