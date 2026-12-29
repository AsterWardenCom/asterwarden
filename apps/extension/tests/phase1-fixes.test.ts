import { describe, expect, it } from 'vitest';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  DEFAULT_GENERATOR_OPTIONS,
  EFF_WORDLIST,
  evaluatePasswordStrength,
  generateLocalUsername,
  generateSecret,
} from '../src/core/generator';
import { GeneratorView } from '../src/popup/components/GeneratorView';

describe('AW-138-H09 · EFF 7,776-Word Passphrase Generator & True Entropy', () => {
  it('loads all 7,776 unique EFF words and sets default wordCount to 5', () => {
    expect(EFF_WORDLIST.length).toBe(7776);
    expect(new Set(EFF_WORDLIST).size).toBe(7776);
    expect(EFF_WORDLIST[0]).toBe('abacus');
    expect(EFF_WORDLIST[EFF_WORDLIST.length - 1]).toBe('zoom');
    expect(DEFAULT_GENERATOR_OPTIONS.wordCount).toBe(5);
  });

  it('clamps passphrase wordCount below 4 up to 4 and above 20 down to 20', () => {
    for (const requested of [-2, 0, 1, 2, 3]) {
      const phrase = generateSecret({
        ...DEFAULT_GENERATOR_OPTIONS,
        mode: 'passphrase',
        wordCount: requested,
        separator: '|',
        capitalize: false,
        includeNumber: false,
      });
      const words = phrase.split('|');
      expect(words).toHaveLength(4);
      for (const w of words) {
        expect(EFF_WORDLIST).toContain(w);
      }
    }

    const maxPhrase = generateSecret({
      ...DEFAULT_GENERATOR_OPTIONS,
      mode: 'passphrase',
      wordCount: 30,
      separator: '|',
      capitalize: false,
      includeNumber: false,
    });
    expect(maxPhrase.split('|')).toHaveLength(20);
  });

  it('generates passphrases and local usernames exclusively from the 7,776-word EFF list', () => {
    const effSet = new Set(EFF_WORDLIST);
    const seenWords = new Set<string>();

    for (let i = 0; i < 60; i++) {
      const phrase = generateSecret({
        ...DEFAULT_GENERATOR_OPTIONS,
        mode: 'passphrase',
        separator: '|',
        capitalize: false,
        includeNumber: false,
      });
      const words = phrase.split('|');
      expect(words).toHaveLength(5);
      for (const w of words) {
        expect(effSet.has(w)).toBe(true);
        seenWords.add(w);
      }
    }
    // 60 * 5 = 300 draws from 7,776 words will almost certainly exceed the old 228-word cap
    expect(seenWords.size).toBeGreaterThan(228);

    const catchall = generateLocalUsername({
      mode: 'catchall',
      catchallDomain: 'example.com',
    });
    expect(catchall.ok).toBe(true);
    if (catchall.ok) {
      const [word] = catchall.value.split('.');
      expect(effSet.has(word)).toBe(true);
    }

    const randWord = generateLocalUsername({
      mode: 'word',
      capitalize: false,
      includeNumber: false,
    });
    expect(randWord.ok).toBe(true);
    if (randWord.ok) {
      expect(effSet.has(randWord.value)).toBe(true);
    }
  });

  it('evaluates passphrase strength using true EFF wordlist entropy instead of character-length inflation', () => {
    const fourWords = generateSecret({
      ...DEFAULT_GENERATOR_OPTIONS,
      mode: 'passphrase',
      wordCount: 4,
      separator: '-',
      capitalize: true,
      includeNumber: false,
    });
    const fourStrength = evaluatePasswordStrength(fourWords, {
      mode: 'passphrase',
      wordCount: 4,
      includeNumber: false,
    });
    expect(fourStrength.entropyBits).toBe(52); // round(4 * log2(7776)) = 52
    expect(fourStrength.entropyBits).toBeLessThan(100);
    expect(fourStrength.score).toBe(2);

    const fiveWords = generateSecret({
      ...DEFAULT_GENERATOR_OPTIONS,
      mode: 'passphrase',
      wordCount: 5,
      separator: '-',
      capitalize: true,
      includeNumber: false,
    });
    const fiveStrength = evaluatePasswordStrength(fiveWords, {
      mode: 'passphrase',
      wordCount: 5,
      includeNumber: false,
    });
    expect(fiveStrength.entropyBits).toBe(65); // round(5 * log2(7776)) = 65
    expect(fiveStrength.entropyBits).toBeLessThan(100);
    expect(fiveStrength.score).toBe(2);

    const fiveWithNum = evaluatePasswordStrength(`${fiveWords}7`, {
      mode: 'passphrase',
      wordCount: 5,
      includeNumber: true,
    });
    expect(fiveWithNum.entropyBits).toBe(68); // round(5 * log2(7776) + log2(10)) = 68

    const sixWords = evaluatePasswordStrength('a-b-c-d-e-f', {
      mode: 'passphrase',
      wordCount: 6,
      includeNumber: false,
    });
    expect(sixWords.entropyBits).toBe(78);
    expect(sixWords.score).toBe(3);

    // Omitting wordCount with hyphenated EFF words (drop-down, felt-tip, t-shirt, yo-yo) still yields 5-word entropy
    const hyphenatedPhrase = 't-shirt-abacus-yo-yo-able-zoom';
    const inferredHyphenated = evaluatePasswordStrength(hyphenatedPhrase, {
      mode: 'passphrase',
      includeNumber: false,
    });
    expect(inferredHyphenated.entropyBits).toBe(65);

    // Random password evaluation without passphrase context stays intact
    const pwd = generateSecret({ ...DEFAULT_GENERATOR_OPTIONS, mode: 'password', length: 24 });
    expect(evaluatePasswordStrength(pwd).score).toBeGreaterThanOrEqual(3);
  });

  it('handles default hyphen-separated passphrases deterministically even when hyphenated EFF words are sampled', () => {
    const effSet = new Set(EFF_WORDLIST);
    const hyphenatedWords = EFF_WORDLIST.filter((w) => w.includes('-'));
    expect(hyphenatedWords).toEqual(['drop-down', 'felt-tip', 't-shirt', 'yo-yo']);

    const parseHyphenatedEffPhrase = (phrase: string): string[] => {
      const tokens = phrase.split('-');
      const parsed: string[] = [];
      for (let i = 0; i < tokens.length; i++) {
        if (i + 1 < tokens.length && effSet.has(`${tokens[i]}-${tokens[i + 1]}`)) {
          parsed.push(`${tokens[i]}-${tokens[i + 1]}`);
          i += 1;
        } else {
          parsed.push(tokens[i]);
        }
      }
      return parsed;
    };

    for (let i = 0; i < 60; i++) {
      const phrase = generateSecret({
        ...DEFAULT_GENERATOR_OPTIONS,
        mode: 'passphrase',
        separator: '-',
        capitalize: false,
        includeNumber: false,
      });
      const words = parseHyphenatedEffPhrase(phrase);
      expect(words).toHaveLength(5);
      for (const w of words) {
        expect(effSet.has(w)).toBe(true);
      }
    }
  });

  it('renders GeneratorView cleanly with updated passphrase defaults', () => {
    const html = renderToStaticMarkup(
      React.createElement(GeneratorView, {
        defaultEmail: 'alice@example.com',
        onCopy: () => {},
      }),
    );
    expect(html).toContain('bits');
  });
});
