import React, { useState } from 'react';
import { analyzeHeaders } from './analyzer.js';

function Finding({ item }) {
  return (
    <article className={`finding ${item.level}`}>
      <h3>{item.title}</h3>
      <p>{item.note} {item.nextStep}</p>
    </article>
  );
}

export default function App() {
  const [text, setText] = useState('');
  const [results, setResults] = useState([]);
  const [message, setMessage] = useState('Вставьте пример и нажмите «Проверить».');

  function check() {
    try {
      const findings = analyzeHeaders(text);
      setResults(findings);
      setMessage(`Проверка завершена. Найдено пунктов: ${findings.length}. Это не оценка безопасности сайта.`);
    } catch (error) {
      setResults([]);
      setMessage(error.message);
    }
  }

  function clear() {
    setText('');
    setResults([]);
    setMessage('Поле очищено.');
  }

  return (
    <>
      <main className="wrap">
        <header>
          <span className="eyebrow">Проверка безопасности сайта</span>
          <h1>HTTP-заголовки и cookie</h1>
          <p className="intro">Вставьте ответ сервера и получите список базовых настроек, которые стоит проверить.</p>
        </header>

        <section className="guide" aria-labelledby="guide-title">
          <h2 id="guide-title">Как получить заголовки</h2>
          <ol>
            <li>Откройте свой сайт в браузере и нажмите <kbd>F12</kbd> или <kbd>⌘</kbd> <kbd>⌥</kbd> <kbd>I</kbd>.</li>
            <li>Перейдите во вкладку <b>Network</b>, обновите страницу и выберите основной запрос страницы.</li>
            <li>В разделе <b>Headers</b> скопируйте <b>Response Headers</b> в поле ниже.</li>
          </ol>
          <p>Не вставляйте реальные значения cookie, токены или персональные данные.</p>
        </section>

        <section className="panel input-panel">
          <label htmlFor="headers">Текст ответа</label>
          <textarea
            id="headers"
            maxLength={12000}
            value={text}
            onChange={(event) => setText(event.target.value)}
            placeholder={'Content-Security-Policy: default-src \'self\'\nSet-Cookie: session=REDACTED; Secure; HttpOnly; SameSite=Lax'}
            spellCheck="false"
          />
          <div className="buttons">
            <button onClick={check}>Проверить</button>
            {text && <button className="link-button" onClick={clear}>Очистить</button>}
          </div>
          <p className="message" role="status" aria-live="polite">{message}</p>
        </section>

        <section className="results" aria-labelledby="results-title">
          <h2 id="results-title">Результат</h2>
          {results.length === 0 ? (
            <p className="muted">Результаты появятся после проверки.</p>
          ) : (
            results.map((item, index) => <Finding key={`${item.title}-${index}`} item={item} />)
          )}
        </section>

        <p className="note">Проверка выполняется в браузере, данные никуда не отправляются. Результат — подсказка, а не аудит безопасности.</p>
      </main>
    </>
  );
}
