"use client";
import {useEffect} from "react";
import {connect} from "./scanner";

export default function Home(){
  useEffect(connect, []);
  return <main>
    <header>
      <strong><svg width="34" height="38" viewBox="0 0 36 40" aria-hidden="true"><path fill="#70f3cb" d="M18 1L34 7V18Q34 31 18 39Q2 31 2 18V7Z"/><path d="M10 19L16 25L26 14" fill="none" stroke="#093237" strokeWidth="3" strokeLinecap="round"/></svg>CyberCoach</strong>
      <nav><button id="size" aria-label="Larger text" aria-pressed="false">Aa</button><button id="contrast" aria-pressed="false">Contrast</button><button id="lang">Español</button></nav>
    </header>
    <article id="coach">
      <div className="intro">
        <small id="tag">INVITE-ONLY BETA</small>
        <h1><span id="heading">Pause. Check.</span> <em id="act">Act.</em></h1>
        <p id="subtitle">This noncommercial student hackathon experiment helps you practice spotting scams. It can miss scams and can’t prove anything is safe.</p>
        <svg className="art" aria-hidden="true" viewBox="0 0 490 275">
          <defs>
            <linearGradient id="paper" x2="0.8" y2="1"><stop stopColor="#fffdf1"/><stop offset="1" stopColor="#a6dfda"/></linearGradient>
            <linearGradient id="glass" x2="1" y2="1"><stop stopColor="#27d9ad"/><stop offset="1" stopColor="#006764"/></linearGradient>
          </defs>
          <g fill="none" stroke="#63d9c5">
            <ellipse cx="226" cy="133" rx="218" ry="78" transform="rotate(-14 226 133)" opacity=".45"/>
            <circle cx="234" cy="132" r="126" opacity=".2"/>
            <circle cx="234" cy="132" r="113" strokeDasharray="2 8" opacity=".55"/>
          </g>
          <path fill="#ffcc78" d="M69 53l5 13 13 5-13 5-5 13-5-13-13-5 13-5Z"/>
          <path fill="#90fbd1" d="M398 78l4 11 11 4-11 4-4 11-4-11-11-4 11-4Z"/>
          <circle cx="111" cy="217" r="6" fill="#91eacf"/>
          <g transform="rotate(-10 200 126)">
            <rect x="97" y="67" rx="19" width="204" height="126" fill="#379b92"/>
            <rect x="97" y="59" rx="19" width="204" height="126" fill="url(#paper)"/>
            <path d="M99 74l94 71q9 6 17 0l90-71" fill="#9bd3cc"/>
            <path d="M99 70l94 63q9 6 17 0l90-63q-5-11-18-11H116q-13 0-17 11" fill="#fffdf3"/>
          </g>
          <g className="lens">
            <path d="M315 175l65 57" stroke="#053235" strokeWidth="38" strokeLinecap="round"/>
            <path d="M315 170l65 57" stroke="#9befd6" strokeWidth="29" strokeLinecap="round"/>
            <path d="M319 165l63 55" stroke="white" strokeWidth="5" strokeLinecap="round"/>
            <circle cx="272" cy="136" r="75" fill="#064549"/>
            <circle cx="272" cy="130" r="74" fill="url(#glass)" stroke="#bdffe9" strokeWidth="7"/>
            <circle cx="272" cy="130" r="64" fill="none" stroke="#08615e" strokeWidth="3"/>
            <path d="M272 89l33 13v22q0 31-33 48-33-17-33-48v-22Z" fill="#effff2"/>
            <path d="M256 127l12 12 21-23" stroke="#0b6c63" strokeWidth="7" fill="none" strokeLinecap="round" strokeLinejoin="round"/>
          </g>
        </svg>
      </div>
      <section id="form">
        <h2 id="question">Let’s take a look.</h2>
        <div className="modes">
          <button id="message" aria-pressed="true"><svg viewBox="0 0 24 24"><path d="M4 4H20V17H10L4 21Z M8 9H16M8 13H13"/></svg><span>Message</span></button>
          <button id="url" aria-pressed="false"><svg viewBox="0 0 24 24"><path d="M9 15L15 9M10 8L14 4A4.3 4.3 0 0 1 20 10L16 14M8 10L4 14A4.3 4.3 0 0 0 10 20L14 16"/></svg><span>Link</span></button>
          <button id="screenshot" aria-pressed="false"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M4 18L10 12L14 16L18 12L21 15M8 8H10"/></svg><span>Screenshot</span></button>
        </div>
        <div id="upload" hidden><p id="hint"></p><input type="file" id="image" aria-describedby="hint private privacy" accept="image/png,image/jpeg" aria-label="Screenshot" /></div>
        <div className="row"><label htmlFor="input" id="label">Paste your message</label><button id="sample">Start with a sample</button></div>
        <textarea id="input" aria-describedby="private privacy" autoComplete="off" maxLength={4000} spellCheck={false} placeholder="Paste a text, email or chat here…" />
        <div className="row"><button id="clear">Clear</button><output id="count">0 / 4,000</output></div>
        <div className="privacy"><svg aria-hidden="true" viewBox="0 0 24 24"><rect x="4" y="10" width="16" height="12" rx="3"/><path d="M7 10V7a5 5 0 0 1 10 0v3M12 15v3"/></svg><div><b id="private">Fictional or anonymized examples only</b><p id="privacy">Never enter passwords, codes or sensitive screenshots. CyberCoach receives the text and check type. AI is off for this check.</p></div></div>
        <button id="scan" aria-describedby="private privacy" className="primary">Check message</button>
        
      </section>
      <section id="result" hidden>
        <div className="row"><small id="rules">PATTERN CHECK</small><button id="back">Edit input</button></div>
        <h2 tabIndex={-1} id="risk"></h2>
        <p id="note"></p>
        <h3 id="why">What stood out</h3><ul id="signals"></ul>
        <div className="plan"><h3 id="next">Your next steps</h3><div id="action"></div></div>
        <p id="comparison"></p>
        <details id="remote" hidden><summary id="summary">Optional AI review</summary><p id="warning"></p><pre id="preview"></pre><button id="ai">Send preview</button></details>
        <p id="votes" role="status"></p><div className="row"><button id="report">Save report</button><button id="again">New check</button></div>
      </section>
      <div role="status" id="status"></div>
      <footer><details className="foot"><summary id="about">How does this work?</summary><p id="info">CyberCoach checks English wording and link patterns on its server without opening links. It can miss scams or flag genuine messages. Confirm requests through an official channel.</p></details>
      <details className="foot"><summary id="recent">Recent checks</summary><ol id="history"></ol><button id="erase">Clear history</button></details>
    </footer></article>
  </main>
}
