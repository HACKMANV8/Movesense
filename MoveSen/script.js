// script.js (cleaned + email/text analyze + threat map)

// ---------- TypeWriter ----------
class TypeWriter {
    constructor(element, words = [], wait = 3000) {
        this.element = element;
        this.words = Array.isArray(words) ? words : [];
        this.txt = '';
        this.wordIndex = 0;
        this.wait = parseInt(wait, 10) || 3000;
        this.isDeleting = false;
        this._timeout = null;
        if (this.element && this.words.length) {
            this.type();
        }
    }

    type() {
        const current = this.wordIndex % this.words.length;
        const fullTxt = this.words[current];

        if (this.isDeleting) this.txt = fullTxt.substring(0, this.txt.length - 1);
        else this.txt = fullTxt.substring(0, this.txt.length + 1);

        this.element.innerHTML = `<span class="txt">${this.txt}</span>`;

        let typeSpeed = 100;
        if (this.isDeleting) typeSpeed /= 2;

        if (!this.isDeleting && this.txt === fullTxt) {
            typeSpeed = this.wait;
            this.isDeleting = true;
        } else if (this.isDeleting && this.txt === '') {
            this.isDeleting = false;
            this.wordIndex++;
            typeSpeed = 500;
        }

        this._timeout = setTimeout(() => this.type(), typeSpeed);
    }

    stop() {
        if (this._timeout) {
            clearTimeout(this._timeout);
            this._timeout = null;
        }
    }
}

// ---------- DOMContentLoaded init ----------
document.addEventListener('DOMContentLoaded', () => {
    // Typing
    const txtElement = document.querySelector('.typing-text');
    if (txtElement) {
        if (!txtElement.getAttribute('data-words')) {
            txtElement.setAttribute('data-words', JSON.stringify([
                'Phishing Attacks',
                'Malicious Links',
                'Online Scams',
                'Fake Websites'
            ]));
        }
        if (!txtElement.getAttribute('data-wait')) {
            txtElement.setAttribute('data-wait', '2000');
        }
        let words = [];
        try { words = JSON.parse(txtElement.getAttribute('data-words') || '[]'); } catch (e) { console.warn('Invalid data-words'); }
        const wait = txtElement.getAttribute('data-wait') || 3000;
        new TypeWriter(txtElement, words, wait);
    }

    initTabs();
    initNavSmoothScroll();
    initScrollSpy();

    // New inits:
    initAnalyzeButtons();
    initThreatMap(); // will quietly fail if #threatMap not present (safe)
});

// ---------- Tabs ----------
function initTabs() {
    const tabContents = Array.from(document.querySelectorAll('.tab-content'));
    const tabButtons = Array.from(document.querySelectorAll('.tab-btn'));
    const tabIds = tabContents.map(tc => tc.id);

    tabButtons.forEach((btn, index) => {
        const targetId = tabIds[index] || btn.getAttribute('data-target');
        if (!targetId) return;
        btn.addEventListener('click', (e) => openTab(targetId, btn));
    });

    if (!tabContents.some(tc => tc.classList.contains('active')) && tabContents[0]) {
        tabContents[0].classList.add('active');
        if (tabButtons[0]) tabButtons[0].classList.add('active');
    }
}

function openTab(tabName, buttonElement) {
    const tabContents = document.querySelectorAll('.tab-content');
    const tabButtons = document.querySelectorAll('.tab-btn');
    tabContents.forEach(tab => tab.classList.remove('active'));
    tabButtons.forEach(btn => btn.classList.remove('active'));
    const target = document.getElementById(tabName);
    if (target) target.classList.add('active');
    if (buttonElement) buttonElement.classList.add('active');
}

// ---------- Smooth scroll ----------
function initNavSmoothScroll() {
    const navLinks = document.querySelectorAll('.nav-link');
    navLinks.forEach(link => {
        const href = link.getAttribute('href');
        if (!href || !href.startsWith('#')) return;
        link.addEventListener('click', (e) => {
            e.preventDefault();
            const id = href.slice(1);
            scrollToSection(id);
        });
    });
}
function scrollToSection(sectionId) {
    const el = document.getElementById(sectionId);
    if (!el) return;
    el.scrollIntoView({ behavior: 'smooth' });
}

// ---------- Scroll spy fallback ----------
function initScrollSpy() {
    const sections = document.querySelectorAll('section[id]');
    const navLinks = document.querySelectorAll('.nav-link');

    if (!('IntersectionObserver' in window)) {
        window.addEventListener('scroll', throttle(highlightOnScroll, 100));
        highlightOnScroll();
        return;
    }

    const options = { root: null, rootMargin: '-40% 0px -40% 0px', threshold: 0 };
    const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
            if (entry.isIntersecting) {
                const id = entry.target.getAttribute('id');
                navLinks.forEach(link => link.classList.toggle('active', link.getAttribute('href') === `#${id}`));
            }
        });
    }, options);

    sections.forEach(section => observer.observe(section));
}
function highlightOnScroll() {
    const sections = document.querySelectorAll('section[id]');
    let current = '';
    sections.forEach(section => {
        const sectionTop = section.offsetTop;
        if (window.scrollY >= sectionTop - 200) current = section.getAttribute('id');
    });
    const navLinks = document.querySelectorAll('.nav-link');
    navLinks.forEach(link => {
        link.classList.toggle('active', link.getAttribute('href') === `#${current}`);
    });
}
function throttle(fn, wait) {
    let time = Date.now();
    return function () {
        if ((time + wait - Date.now()) < 0) {
            fn();
            time = Date.now();
        }
    };
}

// ---------- URL Scanner (real fetch) ----------
async function scanURL() {
    const urlInput = document.getElementById('urlInput');
    const resultArea = document.getElementById('urlResult');
    const raw = urlInput ? urlInput.value.trim() : '';
    if (!raw) {
        alert('Please enter a URL to scan');
        return;
    }

    resultArea.innerHTML = `
        <div class="loading-state">
            <div class="scanning-animation">
                <div class="radar-small"></div>
            </div>
            <p>Analyzing URL for phishing patterns...</p>
        </div>
    `;

    const payload = { url: raw };
    try {
        const resp = await fetch('http://localhost:5000/api/scan/url', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        if (!resp.ok) {
            const text = await resp.text();
            resultArea.innerHTML = `<div class="result-danger"><p>Server error: ${resp.status} ${resp.statusText}</p><pre style="white-space:pre-wrap">${text}</pre></div>`;
            return;
        }

        const data = await resp.json();
        renderResultInCard(document.getElementById('url-tab') || document.body, data, raw);
    } catch (err) {
        console.error('scanURL error', err);
        resultArea.innerHTML = `<div class="result-danger"><p>Network error: ${err.message}</p></div>`;
    }
}

// ---------- Render results helper ----------
function renderResultInCard(container, data, fallbackText = '') {
    if (!container) return;
    const resultArea = container.querySelector('.result-area') || container.querySelector('.scanner-body');
    if (!resultArea) return console.warn('No result area found in', container);
    if (!data) {
        resultArea.innerHTML = `<div class="result-danger"><p>No data returned</p></div>`;
        return;
    }

    const indicators = (data.indicators && data.indicators.length) ? data.indicators.join(', ') : 'none';
    const mainText = data.details && data.details.url ? data.details.url : fallbackText;

    if (data.verdict === 'phishing' || data.verdict === 'suspicious') {
        resultArea.innerHTML = `
            <div class="result-danger">
                <div class="result-header">
                    <i class="fas fa-exclamation-triangle"></i>
                    <h4>${data.verdict === 'phishing' ? 'Phishing Threat Detected!' : 'Suspicious'}</h4>
                </div>
                <div class="result-details">
                    <p>${mainText || ''}</p>
                    <div class="confidence">Confidence: ${data.confidence}%</div>
                    <div class="indicators">Indicators: ${indicators}</div>
                </div>
            </div>
        `;
    } else {
        resultArea.innerHTML = `
            <div class="result-safe">
                <div class="result-header">
                    <i class="fas fa-check-circle"></i>
                    <h4>No Threats Detected</h4>
                </div>
                <div class="result-details">
                    <p>${mainText || ''}</p>
                    <div class="confidence">Confidence: ${data.confidence}%</div>
                    <div class="indicators">Indicators: ${indicators}</div>
                </div>
            </div>
        `;
    }
}

// ---------- Email & Text analyze UI wiring ----------
function initAnalyzeButtons() {
    // Email tab
    const emailTab = document.getElementById('email-tab');
    if (emailTab) {
        const emailBtn = emailTab.querySelector('.scan-btn');
        emailBtn?.addEventListener('click', async () => {
            const inputs = emailTab.querySelectorAll('input, textarea');
            const from = (inputs[0] && inputs[0].value) || '';
            const body = (inputs[1] && inputs[1].value) || '';
            const subject = ''; // you can add an input for subject if desired
            await analyzeEmailUI({ from, subject, text: body }, emailTab);
        });
    }

    // Text tab
    const textTab = document.getElementById('text-tab');
    if (textTab) {
        const textBtn = textTab.querySelector('.scan-btn');
        textBtn?.addEventListener('click', async () => {
            const ta = textTab.querySelector('textarea');
            const body = (ta && ta.value) || '';
            await analyzeTextUI(body, textTab);
        });
    }
}

async function analyzeEmailUI(payload, container) {
    container = container || document.getElementById('email-tab');
    const resultArea = container.querySelector('.result-area') || container.querySelector('.scanner-body');
    resultArea.innerHTML = `<div class="loading-state"><p>Analyzing email...</p></div>`;
    try {
        const resp = await fetch('http://localhost:5000/api/scan/email', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ from: payload.from, subject: payload.subject, text: payload.text })
        });
        if (!resp.ok) {
            const txt = await resp.text();
            resultArea.innerHTML = `<div class="result-danger"><p>Server error: ${resp.status}</p><pre>${txt}</pre></div>`;
            return;
        }
        const data = await resp.json();
        renderResultInCard(container, data);
    } catch (err) {
        console.error('analyzeEmailUI error', err);
        resultArea.innerHTML = `<div class="result-danger"><p>Network error: ${err.message}</p></div>`;
    }
}

async function analyzeTextUI(text, container) {
    container = container || document.getElementById('text-tab');
    const resultArea = container.querySelector('.result-area') || container.querySelector('.scanner-body');
    resultArea.innerHTML = `<div class="loading-state"><p>Analyzing message...</p></div>`;
    try {
        const resp = await fetch('http://localhost:5000/api/scan/text', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text })
        });
        if (!resp.ok) {
            const txt = await resp.text();
            resultArea.innerHTML = `<div class="result-danger"><p>Server error: ${resp.status}</p><pre>${txt}</pre></div>`;
            return;
        }
        const data = await resp.json();
        renderResultInCard(container, data);
    } catch (err) {
        console.error('analyzeTextUI error', err);
        resultArea.innerHTML = `<div class="result-danger"><p>Network error: ${err.message}</p></div>`;
    }
}

// ---------- Threat map (Leaflet) ----------
async function initThreatMap() {
    const mapEl = document.getElementById('threatMap');
    if (!mapEl) return; // no map in DOM — safe exit

    // lazy-load Leaflet if not present (should be loaded in index.html ideally)
    if (typeof L === 'undefined') {
        console.warn('Leaflet not loaded. Please include Leaflet CSS+JS in index.html');
        return;
    }

    const map = L.map('threatMap', { worldCopyJump: true }).setView([20, 0], 2);
    L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
        attribution: '&copy; OpenStreetMap contributors'
    }).addTo(map);

    try {
        const resp = await fetch('http://localhost:5000/api/incidents/recent');
        if (!resp.ok) {
            console.warn('Failed to fetch incidents for threat map', resp.status);
            return;
        }
        const incidents = await resp.json();
        incidents.forEach((inc) => {
            const lat = inc.geo?.lat || (Math.random() * 160 - 80); // demo fallback
            const lon = inc.geo?.lon || (Math.random() * 360 - 180);
            const color = inc.verdict === 'phishing' ? '#ef4444' : inc.verdict === 'suspicious' ? '#f59e0b' : '#10b981';
            const marker = L.circleMarker([lat, lon], { radius: 6, color }).addTo(map);
            marker.bindPopup(`<b>${inc.verdict.toUpperCase()}</b><br/>${inc.meta?.url || (inc.details && inc.details.urls && inc.details.urls[0] && inc.details.urls[0].url) || 'n/a'}<br/>Confidence: ${inc.confidence}`);
        });
    } catch (err) {
        console.error('initThreatMap error', err);
    }
}

// ---------- Inject additional styles ----------
const additionalStyles = `
.loading-state { text-align: center; padding: 2rem; }
.scanning-animation { position: relative; width: 80px; height: 80px; margin: 0 auto 1rem; }
.radar-small { width: 100%; height: 100%; border: 2px solid var(--primary); border-radius: 50%; position: relative; }
.radar-small::after { content: ''; position: absolute; top: 0; left: 50%; width: 2px; height: 100%; background: var(--primary); transform-origin: bottom; animation: scan 1s linear infinite; }
.result-danger, .result-safe { padding: 1.5rem; border-radius: 0.5rem; text-align: center; }
.result-danger { background: rgba(239, 68, 68, 0.08); border: 1px solid var(--danger); }
.result-safe { background: rgba(16, 185, 129, 0.08); border: 1px solid var(--secondary); }
.result-header { display:flex; align-items:center; justify-content:center; gap:0.5rem; margin-bottom:1rem; }
.result-header i { font-size:1.5rem; }
.confidence { margin:1rem 0; font-weight:600; }
`;
(function injectStyles() {
    if (!document.head.querySelector('#phishdet-js-styles')) {
        const styleSheet = document.createElement('style');
        styleSheet.id = 'phishdet-js-styles';
        styleSheet.innerText = additionalStyles;
        document.head.appendChild(styleSheet);
    }
})();
