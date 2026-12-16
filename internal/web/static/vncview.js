// Settings' Browser tab: opt-in live browser screen via noVNC (/novnc/),
// bidirectional clipboard helpers, and platform tab buttons without reload.
import RFB from '/novnc/core/rfb.js';

const wrap = document.querySelector('[data-vnc-wrap]');
const box = document.querySelector('[data-vnc]');
const msg = box && box.querySelector('.vnc-msg');
const msgText = box && box.querySelector('.vnc-msg-text');
const retryBtn = box && box.querySelector('[data-vnc-retry]');
const toggleBtn = document.querySelector('[data-vnc-toggle]');
const stateChip = document.querySelector('[data-browser-state]');
const closeBtn = document.querySelector('[data-browser-close]');

const clipInput = document.querySelector('[data-vnc-clip-input]');
const pasteBtn = document.querySelector('[data-vnc-paste]');
const copyBtn = document.querySelector('[data-vnc-copy]');
const clipStatus = document.querySelector('[data-vnc-clip-status]');

let watching = false;
let rfb = null;
let connected = false;
let connecting = false;
let everConnected = false;
let attempts = 0;
let failed = false;
let reconnectTimer = null;
let statusTimer = null;
let lastRemoteClipboard = '';
let clipStatusTimer = 0;

function txt(key, fallback) {
  return (box && box.dataset[key]) || fallback;
}

function running() {
  return !!(box && box.hasAttribute('data-running'));
}

function setClipStatus(text, isError = false) {
  if (!clipStatus) return;
  clearTimeout(clipStatusTimer);
  clipStatus.textContent = text || '';
  clipStatus.classList.toggle('bad', !!isError);
  if (text) {
    clipStatusTimer = setTimeout(() => {
      clipStatus.textContent = '';
      clipStatus.classList.remove('bad');
    }, 3000);
  }
}

async function copyToLocalClipboard(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.append(ta);
  ta.select();
  const ok = document.execCommand('copy');
  ta.remove();
  if (!ok) throw new Error('copy failed');
}

function setRunningState(isRunning) {
  const on = !!isRunning;
  if (box) {
    box.toggleAttribute('data-running', on);
  }
  if (stateChip) {
    stateChip.classList.toggle('ok', on);
    stateChip.textContent = on
      ? (stateChip.dataset.labelRunning || 'Running')
      : (stateChip.dataset.labelStopped || 'Stopped');
  }
  if (closeBtn) {
    closeBtn.disabled = !on;
  }
  if (pasteBtn) {
    pasteBtn.disabled = !on;
  }
  if (copyBtn) {
    copyBtn.disabled = !on;
  }
}

function selectPlatformTab(platform) {
  if (!platform) return;
  for (const item of document.querySelectorAll('.bwr-item')) {
    const input = item.querySelector('input[name="platform"]');
    const active = input?.value === platform;
    item.classList.toggle('is-active', active);
  }
  for (const otp of document.querySelectorAll('[data-otp-live][data-otp-platform]')) {
    const active = otp.dataset.otpPlatform === platform;
    otp.classList.toggle('is-active', active);
    otp.toggleAttribute('data-otp-active', active);
  }
}

// say shows what the screen can't: connecting, failure with retry, or browser closed.
function say(reconnecting = false) {
  if (!box || !msg || !msgText) return;
  let text = '';
  if (!running()) {
    text = txt('msgClosed', 'The browser is closed. Pick a platform above to open it and watch live.');
  } else if (failed) {
    text = txt('msgFailed', 'Could not connect to the live browser screen. Check Logs or try again.');
  } else if (!connected) {
    text = reconnecting
      ? txt('msgReconnecting', 'Reconnecting to the live screen…')
      : txt('msgConnecting', 'Connecting to the live browser screen…');
  }
  msgText.textContent = text;
  if (retryBtn) {
    retryBtn.hidden = !(failed && running());
  }
  msg.hidden = text === '';
}

function disconnect() {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  connected = false;
  connecting = false;
  if (rfb) {
    const prev = rfb;
    rfb = null;
    try { prev.disconnect(); } catch {}
  }
  say(false);
}

function connect(reconnecting = false) {
  if (!watching || !box || !running() || rfb || connecting) return;
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  connecting = true;
  failed = false;
  say(reconnecting);
  const url = (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + box.dataset.vnc;
  const client = new RFB(box.querySelector('.vnc-screen'), url, { shared: true });
  rfb = client;
  client.scaleViewport = true; // the whole screen, fitted to the page
  client.background = 'transparent';
  client.addEventListener('connect', () => {
    if (rfb !== client) return;
    connecting = false;
    connected = true;
    everConnected = true;
    attempts = 0;
    failed = false;
    say(false);
  });
  client.addEventListener('clipboard', (e) => {
    if (rfb !== client) return;
    const text = typeof e?.detail?.text === 'string' ? e.detail.text : '';
    if (!text) return;
    lastRemoteClipboard = text;
    if (clipInput) clipInput.value = text;
  });
  client.addEventListener('disconnect', () => {
    if (rfb !== client) return;
    rfb = null;
    connecting = false;
    connected = false;
    if (!watching || !running()) {
      say(false);
      return;
    }
    attempts += 1;
    if (!everConnected || attempts >= 3) {
      failed = true;
      say(false);
      return;
    }
    say(true);
    reconnectTimer = setTimeout(() => connect(true), 1500);
  });
}

async function pollStatus() {
  if (!watching || !box || !box.dataset.statusUrl || document.hidden) return;
  try {
    const res = await fetch(box.dataset.statusUrl, { headers: { Accept: 'application/json' }, cache: 'no-store' });
    if (!res.ok) return;
    const d = await res.json();
    setRunningState(!!d.running);
    if (d.running && !rfb && !connecting && !failed) {
      connect(false);
    } else if (!d.running && (rfb || connecting || failed)) {
      failed = false;
      attempts = 0;
      disconnect();
    } else {
      say(false);
    }
  } catch {}
}

function startPolling() {
  if (statusTimer || !box || !box.dataset.statusUrl) return;
  statusTimer = setInterval(pollStatus, 4000);
}

function stopPolling() {
  if (!statusTimer) return;
  clearInterval(statusTimer);
  statusTimer = null;
}

function setWatching(on) {
  watching = !!on;
  if (wrap) {
    wrap.hidden = !watching;
  }
  if (toggleBtn) {
    toggleBtn.setAttribute('aria-expanded', watching ? 'true' : 'false');
    const labelEl = toggleBtn.querySelector('[data-vnc-toggle-label]') || toggleBtn;
    labelEl.textContent = watching
      ? (toggleBtn.dataset.labelClose || 'Hide screen')
      : (toggleBtn.dataset.labelOpen || 'Watch screen');
  }
  if (!watching) {
    stopPolling();
    failed = false;
    attempts = 0;
    disconnect();
    return;
  }
  attempts = 0;
  everConnected = false;
  failed = false;
  say(false);
  startPolling();
  pollStatus();
  if (running()) {
    connect(false);
  }
}

setRunningState(running());

if (toggleBtn) {
  toggleBtn.addEventListener('click', () => setWatching(!watching));
}

if (retryBtn) {
  retryBtn.addEventListener('click', () => {
    attempts = 0;
    failed = false;
    connect(false);
  });
}

if (pasteBtn) {
  pasteBtn.addEventListener('click', async () => {
    let text = clipInput ? clipInput.value : '';
    if (!text && navigator.clipboard && typeof navigator.clipboard.readText === 'function') {
      try {
        text = await navigator.clipboard.readText();
        if (text && clipInput) clipInput.value = text;
      } catch {}
    }
    if (!text) {
      setClipStatus(pasteBtn.dataset.labelEmpty || clipStatus?.dataset.labelEmpty || 'Nothing to paste', true);
      return;
    }
    pasteBtn.disabled = true;
    try {
      if (rfb && connected && typeof rfb.clipboardPasteFrom === 'function') {
        try { rfb.clipboardPasteFrom(text); } catch {}
      }
      const res = await fetch('/settings/browser/clipboard', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({ text }),
      });
      let reply = null;
      try { reply = await res.json(); } catch {}
      if (typeof reply?.running === 'boolean') {
        setRunningState(reply.running);
      }
      if (!res.ok) {
        setClipStatus(reply?.error || 'Could not paste to browser', true);
        return;
      }
      setClipStatus(pasteBtn.dataset.labelDone || clipStatus?.dataset.labelPasted || 'Pasted to browser', false);
    } catch {
      setClipStatus('Could not paste to browser', true);
    } finally {
      pasteBtn.disabled = !running();
    }
  });
}

if (copyBtn) {
  copyBtn.addEventListener('click', async () => {
    copyBtn.disabled = true;
    try {
      let text = '';
      let reply = null;
      const res = await fetch('/settings/browser/clipboard', {
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { Accept: 'application/json' },
      });
      try { reply = await res.json(); } catch {}
      if (typeof reply?.running === 'boolean') {
        setRunningState(reply.running);
      }
      if (res.ok) {
        text = (reply && typeof reply.text === 'string' && reply.text) || lastRemoteClipboard || '';
      } else if (lastRemoteClipboard) {
        text = lastRemoteClipboard;
      } else {
        setClipStatus(reply?.error || 'Could not copy from browser', true);
        return;
      }
      if (!text) {
        setClipStatus(copyBtn.dataset.labelEmpty || clipStatus?.dataset.labelEmpty || 'Nothing selected in browser', true);
        return;
      }
      if (clipInput) clipInput.value = text;
      try {
        await copyToLocalClipboard(text);
      } catch {}
      setClipStatus(copyBtn.dataset.labelDone || clipStatus?.dataset.labelCopied || 'Copied from browser', false);
    } catch {
      if (lastRemoteClipboard) {
        if (clipInput) clipInput.value = lastRemoteClipboard;
        try { await copyToLocalClipboard(lastRemoteClipboard); } catch {}
        setClipStatus(copyBtn.dataset.labelDone || clipStatus?.dataset.labelCopied || 'Copied from browser', false);
      } else {
        setClipStatus('Could not copy from browser', true);
      }
    } finally {
      copyBtn.disabled = !running();
    }
  });
}

window.addEventListener('huntdeck:vnc-paste', (e) => {
  const text = typeof e?.detail?.text === 'string' ? e.detail.text : '';
  if (text && rfb && connected && typeof rfb.clipboardPasteFrom === 'function') {
    try { rfb.clipboardPasteFrom(text); } catch {}
  }
});

document.addEventListener('visibilitychange', () => {
  if (watching && !document.hidden) pollStatus();
});

window.addEventListener('pagehide', () => {
  clearTimeout(clipStatusTimer);
  if (watching) {
    stopPolling();
    disconnect();
  }
});

const errLine = document.querySelector('.bwr-err');
const infoLine = document.querySelector('.bwr-info');
function showError(text) {
  if (!errLine) return;
  errLine.textContent = text;
  errLine.hidden = text === '';
}
function showInfo(text) {
  if (!infoLine) return;
  infoLine.textContent = text;
  infoLine.hidden = text === '';
}

// The buttons post as forms without a script; with it, they stay on the page.
for (const form of document.querySelectorAll('form[data-browser]')) {
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const button = e.submitter || form.querySelector('button');
    button.disabled = true;
    const platform = form.querySelector('input[name="platform"]')?.value || '';
    try {
      const res = await fetch(form.action, { method: 'POST', body: new FormData(form), headers: { Accept: 'application/json' } });
      const reply = await res.json();
      setRunningState(!!reply.running);
      if (reply.running) {
        if (platform) selectPlatformTab(platform);
        if (watching && !rfb && !connecting) {
          attempts = 0;
          failed = false;
          connect(false);
        }
      } else {
        failed = false;
        attempts = 0;
        if (watching || rfb || connecting) {
          disconnect();
        }
      }
      showError(reply.error || '');
      showInfo(reply.message || '');
    } catch {
      form.submit();
    } finally {
      if (button !== closeBtn) {
        button.disabled = false;
      } else {
        button.disabled = !running();
      }
    }
  });
}

window.addEventListener('huntdeck:signin-started', () => {
  startPolling();
  if (watching) {
    setTimeout(pollStatus, 800);
  }
});
