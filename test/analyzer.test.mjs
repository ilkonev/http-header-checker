import assert from 'node:assert/strict';
import test from 'node:test';
import { analyzeHeaders } from '../src/analyzer.js';

test('показывает отсутствующие атрибуты cookie', () => {
  const results = analyzeHeaders('Set-Cookie: session=secret-value; Path=/');

  assert(results.some((item) => item.title.includes('нет Secure')));
  assert(results.some((item) => item.title.includes('нет HttpOnly')));
  assert(!results.some((item) => item.note.includes('secret-value')));
});

test('распознаёт базово настроенный ответ', () => {
  const results = analyzeHeaders(
    "Strict-Transport-Security: max-age=31536000\n" +
    "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\n" +
    'X-Content-Type-Options: nosniff\n' +
    'Referrer-Policy: strict-origin-when-cross-origin\n' +
    'Set-Cookie: session=x; Secure; HttpOnly; SameSite=Lax',
  );

  assert(results.some((item) => item.title === 'HSTS найден'));
  assert(results.some((item) => item.title === 'CSP найдена'));
  assert(!results.some((item) => item.title.includes('нет HttpOnly')));
});

test('ограничивает слишком длинный ввод', () => {
  assert.throws(() => analyzeHeaders('x'.repeat(12001)), /12 000 символов/);
});
