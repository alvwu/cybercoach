"use client";
import {useEffect} from "react";
import {connect} from "./scanner";

export default function Home(){
  useEffect(connect, []);
  return <main>
    <header>
      <strong><svg width="34" height="38" viewBox="0 0 36 40" aria-hidden="true"><path fill="#136659" d="M18 1L34 7V18Q34 31 18 39Q2 31 2 18V7Z"/><path d="M10 19L16 25L26 14" fill="none" stroke="white" strokeWidth="3" strokeLinecap="round"/></svg>CyberCoach</strong>
      <nav><button id="size" aria-pressed="false">Aa</button><button id="contrast" aria-pressed="false">Contrast</button><button id="lang">Español</button></nav>
    </header>
    <article>
      <div className="intro">
        <small id="tag">SCAM CHECKER</small>
        <h1 id="heading">Does this look suspicious?</h1>
        <p id="subtitle">Take a moment to check before you reply, click or pay.</p>
      </div>
      <section>
        <div className="modes">
          <button id="message" aria-pressed="true"><svg viewBox="0 0 24 24"><path d="M4 4H20V17H10L4 21Z M8 9H16M8 13H13"/></svg><span>Message</span></button>
          <button id="url" aria-pressed="false"><svg viewBox="0 0 24 24"><path d="M9 15L15 9M10 8L14 4A4.3 4.3 0 0 1 20 10L16 14M8 10L4 14A4.3 4.3 0 0 0 10 20L14 16"/></svg><span>Link</span></button>
          <button id="screenshot" aria-pressed="false"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M4 18L10 12L14 16L18 12L21 15M8 8H10"/></svg><span>Screenshot</span></button>
        </div>
        <div id="upload" hidden><p id="hint"></p><input type="file" id="image" accept="image/png,image/jpeg" aria-label="Screenshot" /></div>
        <div className="row"><label htmlFor="input" id="label">Paste your message</label><button id="sample">Try an example</button></div>
        <textarea id="input" maxLength={4000} spellCheck={false} placeholder="Paste a text, email or chat here…" />
        <div className="row"><button id="clear">Clear</button><output id="count">0 / 4,000</output></div>
        <p id="privacy">Only the text above goes to CyberCoach. Remove private details first. AI is off.</p>
        <button id="scan" className="primary">Check message</button>
        <div role="status" id="status"></div>
      </section>
      <section id="result" hidden>
        <small id="rules">PATTERN CHECK</small>
        <h2 tabIndex={-1} id="risk"></h2>
        <ul id="signals"></ul><p id="note"></p><h3 id="next">What to do next</h3><p id="action"></p>
        <details id="remote" hidden><summary id="summary">Optional AI review</summary><p id="warning"></p><pre id="preview"></pre><button id="ai">Send preview</button></details>
        <p id="votes" role="status"></p><button id="report">Save report</button>
      </section>
      <details className="foot"><summary id="about">How does this work?</summary><p id="info">CyberCoach checks English wording and link patterns on its server without opening links. It can miss scams or flag genuine messages. Confirm requests through an official channel.</p></details>
      <details className="foot"><summary id="recent">Recent checks</summary><ol id="history"></ol><button id="erase">Clear history</button></details>
    </article>
  </main>
}
