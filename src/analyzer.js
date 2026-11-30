const recommendations = {
  hsts: 'Проверьте HTTPS на всём сайте. HSTS включайте после проверки поддоменов и возможности отката.',
  csp: 'Начните с Content-Security-Policy-Report-Only и настройте правила по фактическим ресурсам сайта.',
  frame: 'Решите, должно ли содержимое сайта открываться во фреймах. Настройте CSP frame-ancestors или X-Frame-Options.',
  nosniff: 'Проверьте значение nosniff и корректность Content-Type для файлов.',
  referrer: 'Выберите политику передачи адреса страницы с учётом аналитики и внешних переходов.',
};

function readHeaders(text) {
  const headers = {};
  const cookies = [];

  for (const line of text.split(/\r?\n/)) {
    if (!line.trim() || /^HTTP\//i.test(line)) continue;

    const colon = line.indexOf(':');
    if (colon < 1) continue;

    const name = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();

    if (name === 'set-cookie') {
      cookies.push(value);
    } else {
      headers[name] = value;
    }
  }

  return { headers, cookies };
}

function finding(level, title, note, nextStep) {
  return { level, title, note, nextStep };
}

export function analyzeHeaders(text) {
  if (text.length > 12000) {
    throw new Error('Слишком длинный текст. Максимум — 12 000 символов.');
  }

  const { headers, cookies } = readHeaders(text);
  const results = [];
  const csp = headers['content-security-policy'] || '';

  if (!headers['strict-transport-security']) {
    results.push(finding('high', 'Не найден HSTS', 'Браузер не получает указание запоминать защищённое соединение.', recommendations.hsts));
  } else if (!/max-age\s*=\s*\d+/i.test(headers['strict-transport-security'])) {
    results.push(finding('medium', 'Проверьте HSTS', 'Не удалось найти корректный max-age.', recommendations.hsts));
  } else {
    results.push(finding('good', 'HSTS найден', 'В заголовке есть max-age.', 'Проверьте, подходит ли срок и охват поддоменов вашему сайту.'));
  }

  if (!csp) {
    results.push(finding('high', 'Не найдена CSP', 'Политика помогает ограничивать источники, из которых сайт загружает ресурсы.', recommendations.csp));
  } else if (/unsafe-inline|unsafe-eval|(^|\s)\*(\s|;|$)/i.test(csp)) {
    results.push(finding('medium', 'Проверьте правила CSP', 'Найдены широкие или небезопасные директивы. Это повод для ручной проверки.', recommendations.csp));
  } else {
    results.push(finding('good', 'CSP найдена', 'Проверено наличие и несколько простых признаков.', 'Проверьте полноту и совместимость политики отдельно.'));
  }

  if (!headers['x-frame-options'] && !/frame-ancestors/i.test(csp)) {
    results.push(finding('medium', 'Не найдено ограничение фреймов', 'Не обнаружен X-Frame-Options или frame-ancestors.', recommendations.frame));
  }

  const nosniff = headers['x-content-type-options'];
  if (!nosniff || !/nosniff/i.test(nosniff)) {
    results.push(finding('medium', 'Проверьте X-Content-Type-Options', 'Ожидаемое значение nosniff не найдено.', recommendations.nosniff));
  }

  if (!headers['referrer-policy']) {
    results.push(finding('medium', 'Не найдена Referrer-Policy', 'Правило передачи адреса страницы не задано.', recommendations.referrer));
  }

  if (cookies.length === 0) {
    results.push(finding('medium', 'Set-Cookie не найден', 'В этом примере нет строки, которая устанавливает cookie.', 'Если сайт использует cookie, проверьте каждую строку Set-Cookie в ответе сервера.'));
  }

  cookies.forEach((cookie, index) => {
    const name = `Cookie ${index + 1}`;
    const attributes = cookie.split(';').slice(1).map((part) => part.trim().toLowerCase());
    const has = (attribute) => attributes.includes(attribute);
    const hasSameSite = attributes.some((attribute) => attribute.startsWith('samesite='));

    results.push(finding(
      has('secure') ? 'good' : 'high',
      `${name}: ${has('secure') ? 'Secure найден' : 'нет Secure'}`,
      'Значение cookie не показывается в отчёте.',
      has('secure') ? 'Проверьте, что cookie используется только через HTTPS.' : 'Если cookie должна передаваться только по HTTPS, рассмотрите атрибут Secure.',
    ));
    results.push(finding(
      has('httponly') ? 'good' : 'medium',
      `${name}: ${has('httponly') ? 'HttpOnly найден' : 'нет HttpOnly'}`,
      'HttpOnly ограничивает доступ к cookie из JavaScript, но сам по себе не устраняет XSS.',
      has('httponly') ? 'Проверьте, что клиентскому коду не нужно читать эту cookie.' : 'Если доступ из JavaScript не нужен, рассмотрите HttpOnly.',
    ));
    results.push(finding(
      hasSameSite ? 'good' : 'medium',
      `${name}: ${hasSameSite ? 'SameSite задан' : 'нет SameSite'}`,
      'SameSite влияет на отправку cookie в межсайтовых запросах.',
      hasSameSite ? 'Убедитесь, что значение подходит для входа и интеграций.' : 'Выберите Strict, Lax или None под сценарий; None требует Secure.',
    ));
  });

  if (results.length === 0) {
    results.push(finding('medium', 'Заголовки не распознаны', 'Проверьте формат: имя заголовка, двоеточие и значение.', 'Вставьте строки заголовков ответа, по одной на строку.'));
  }

  return results;
}
