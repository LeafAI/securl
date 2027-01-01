'use strict';
// Trusted static login page. Everything it needs (mode, key, API address) comes from the URL fragment of the
// link delivered over DingTalk or Zulip; nothing fetched from the tunnel decides what is rendered. User input is first
// sealed with AES-256-GCM under the round's one-shot password from that link, and the sealed value is then
// OpenPGP-encrypted to the key from that link, so only ciphertext leaves the browser. When the link asks for it
// (parameter "t"), a code typed by the person (a long-period TOTP code from their authenticator) is stretched
// (PBKDF2) and mixed into the AES key as well; the code itself is never sent anywhere.
(function () {
  const PAGE_VERSION = '7';
  const $ = (id) => document.getElementById(id);

  // Refuse to run inside a frame (a hostile page could otherwise overlay or frame it).
  if (window.top !== window.self) {
    document.body.textContent = 'This page must not be shown inside a frame.';
    return;
  }
  $('ver').textContent = 'v' + PAGE_VERSION;

  const MODES = {
    credential_setup: { label: 'Sign in', fields: [
      { name: 'username', label: 'Username', type: 'text', ac: 'off' },
      { name: 'password', label: 'Password', type: 'password', ac: 'off' },
      { name: 'remember', label: 'Remember credentials', type: 'checkbox', ac: 'off' },
      { name: 'remember_totp', label: 'Remember TOTP (optional)', type: 'checkbox', ac: 'off', requires: 'remember' },
      { name: 'totp_secret', label: 'Upstream TOTP setup secret (Base32)', type: 'password', ac: 'off', requires: 'remember_totp' }] },
    credential_replace: { label: 'Replace remembered credentials', fields: [
      { name: 'username', label: 'Username', type: 'text', ac: 'off' },
      { name: 'password', label: 'Password', type: 'password', ac: 'off' },
      { name: 'remember_totp', label: 'Remember TOTP (optional)', type: 'checkbox', ac: 'off' },
      { name: 'totp_secret', label: 'Upstream TOTP setup secret (Base32)', type: 'password', ac: 'off', requires: 'remember_totp' }] },
    credential_totp: { label: 'Complete two-factor authentication', fields: [
      { name: 'remember_totp', label: 'Remember TOTP (optional)', type: 'checkbox', ac: 'off' },
      { name: 'totp_secret', label: 'Upstream TOTP setup secret (Base32)', type: 'password', ac: 'off', requires: 'remember_totp' },
      { name: 'code', label: 'One-time code (not saved)', type: 'password', ac: 'one-time-code', unless: 'remember_totp' }] },
    shared_approval: { base: 'daily_approval', fields: [] },
    daily_approval: { label: 'Authorize agent access', fields: [] },
    login: { label: 'Sign in', fields: [
      { name: 'username', label: 'Username', type: 'text', ac: 'off' },
      { name: 'password', label: 'Password', type: 'password', ac: 'off' }] },
    totp: { label: 'Two-factor code', fields: [
      { name: 'code', label: 'One-time code', type: 'text', ac: 'one-time-code', numeric: true }] },
    // The two steps that add a driver's own fields (a salt, say) to the sign-in of remembered credentials. Each is the step of
    // the same name without "_x" with the driver's fields added after its own; the driver's fields come from the link and are
    // checked below (parseExtras), everything else about them is fixed here.
    credential_setup_x: { base: 'credential_setup', extras: true },
    credential_replace_x: { base: 'credential_replace', extras: true },
    // The step of a sign-in that the person finishes in their own browser. Its one field is fixed here and never read from the link, and
    // the address it shows comes only from the encrypted part of the link and is checked before it is shown as a link (see oauthLink).
    oauth_paste: { label: 'Sign in at the provider', fixedFields: true, oauth: true, fields: [
      { name: 'callback_url', label: 'The address your browser ended on (paste it here)', type: 'password', ac: 'off' }] },
    // The vault step asks for the one value that opens everything login keeps. Its wording and its single field are fixed
    // here and never read from the link: a link that could choose what is shown above this input could ask for anything.
    vault: { label: 'Unlock the vault', fixedTitle: true, fields: [
      { name: 'passphrase', label: 'Vault passphrase', type: 'password', ac: 'off' }] },
  };
  const FIELD_NAME = /^[a-z_][a-z0-9_]{0,31}$/;
  // A field a driver adds is a plain name (a letter first) and never one that this page or the server already uses; the list is the
  // same as site.ReservedFieldNames on the server.
  const EXTRA_NAME = /^[a-z][a-z0-9_]{0,31}$/;
  const RESERVED_NAMES = new Set(['username', 'password', 'remember', 'remember_totp', 'totp_secret', 'code', 'verifyvalue', 'confirm', 'login_action', 'login_name']);
  const MODE_NAME = /^[a-z0-9_-]{1,32}$/;

  // baseOf is what a step shows: an extras step shows what its base step shows, and its extra fields follow.
  function baseOf(mode) { const m = MODES[mode]; return m && m.base ? MODES[m.base] : m; }
  const ROUND = /^[1-9][0-9]{0,3}$/;
  const IMAGE_URL = /^data:image\/(png|jpeg|gif);base64,[A-Za-z0-9+/]+=*$/;
  const LINK_VERSION = '2';
  const LINK_VERSION_APP = '3'; // answered in the paired app only: this page shows no form for it
  const SEAL_PREFIX = 'v1.';
  const SEAL_LABEL = 'securl/seal/v1';
  const SEAL_PREFIX_FACTOR = 'v2.';
  const SEAL_LABEL_FACTOR = 'securl/seal/v2';
  const FACTOR_ITERATIONS = 200000; // must equal seal.FactorIterations on the server
  const FACTOR_DIGITS = /^[678]$/;
  const LINK_PREFIX = 'l1.';
  const LINK_LABEL = 'securl/link/v1';
  const LINK_IV = 12;
  const LINK_SLOT = LINK_IV + 32 + 16; // IV + wrapped 32-byte key + GCM tag
  const LINK_MAX_SLOTS = 4;
  const PASSWORD_BYTES = 32;
  const MAX_FIELDS = 8;
  const MAX_IMAGE = 200000;

  let ctx = null; // { site, mode, round, api, origin, key, fpr, fields }
  let busy = false;

  function b64urlToBytes(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  // say shows a message; errors use role=alert so screen readers announce them immediately.
  function say(text, cls) {
    const m = $('msg');
    m.textContent = text || '';
    m.className = cls || '';
    m.setAttribute('role', cls === 'bad' ? 'alert' : 'status');
  }

  function grouped(hex) { return (hex || '').toUpperCase().replace(/(.{4})/g, '$1 ').trim(); }

  function paramsFrom(hash) { return new URLSearchParams(hash.replace(/^#/, '')); }

  // parse validates the link strictly: anything unexpected is refused rather than guessed at. The link has a part that
  // is always in the clear (version, step, key, fingerprint: what the person checks before typing anything) and a
  // part that is either in the clear too (a plain link) or encrypted (parameter "e", opened with the unlock code).
  async function parse(p) {
    if (p.get('v') !== LINK_VERSION) throw new Error('Unsupported or missing link version. Ask the AI agent for a new login.');

    const mode = p.get('mode') || '';
    const roundText = p.get('round') || '';
    if (!MODE_NAME.test(mode) || !ROUND.test(roundText)) throw new Error('Bad step in link.');
    const round = parseInt(roundText, 10);

    let fields;
    if (mode === 'custom') {
      let raw;
      try { raw = JSON.parse(new TextDecoder().decode(b64urlToBytes(p.get('fields') || ''))); }
      catch (e) { throw new Error('Bad field list in link.'); }
      if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_FIELDS) throw new Error('Bad field list in link.');
      const seen = new Set();
      fields = raw.map((f) => {
        if (!f || !FIELD_NAME.test(f.name || '') || seen.has(f.name)) throw new Error('Bad field name in link.');
        seen.add(f.name);
        const image = (typeof f.image === 'string' && f.image.length < MAX_IMAGE && IMAGE_URL.test(f.image)) ? f.image : '';
        return { name: f.name, label: String(f.label || f.name).slice(0, 60), type: f.secret ? 'password' : 'text', ac: 'off', image };
      });
    } else if (MODES[mode] && MODES[mode].extras) {
      // an extras step is its base step and the fields the link names, which must be there
      fields = baseOf(mode).fields.concat(parseExtras(p.get('fields')));
    } else if (MODES[mode]) {
      if (p.has('fields')) throw new Error('This step does not take a field list. Do not continue.');
      // The step that shows an address to open is only ever made with an encrypted link: a plain one would have had the address in the
      // link message. Refused here, before anything of the link is read, whatever else it carries.
      if (MODES[mode].oauth && !(p.has('e') && p.has('c'))) throw new Error('This step needs an encrypted link, and this one is not. Do not continue.');
      if (MODES[mode].oauth && (p.has('a') || p.has('h'))) throw new Error('The link is inconsistent (an address in the clear). Do not continue.');
      fields = MODES[mode].fields;
    } else {
      throw new Error('Unknown step "' + mode.slice(0, 32) + '".');
    }

    const expected = (p.get('f') || '').toUpperCase();
    if (!/^[0-9A-F]{40,64}$/.test(expected)) throw new Error('The link is incomplete (no key fingerprint).');
    let key;
    try { key = await openpgp.readKey({ binaryKey: b64urlToBytes(p.get('k') || '') }); }
    catch (e) { throw new Error('The public key in the link is not valid.'); }
    const fpr = key.getFingerprint().toUpperCase();
    if (expected !== fpr) throw new Error('Key fingerprint does not match the link. Do not continue.');

    let factorDigits = 0;
    if (p.has('t')) {
      const t = p.get('t');
      if (!FACTOR_DIGITS.test(t)) throw new Error('Bad one-time code length in link.');
      factorDigits = parseInt(t, 10);
    }

    const base = { mode, round, key, fpr, fields, factorDigits };
    const encrypted = p.has('e') || p.has('c');
    if (encrypted) {
      // An encrypted link carries NONE of the secret parameters in the clear: a link that has both could be steering
      // the page to an address the person never unlocked.
      if (!p.has('e') || !p.has('c')) throw new Error('The link is incomplete (encrypted details without their code length).');
      if (p.has('u') || p.has('s') || p.has('site')) throw new Error('The link is inconsistent (details both encrypted and in the clear).');
      if (!FACTOR_DIGITS.test(p.get('c'))) throw new Error('Bad unlock code length in link.');
      const blob = p.get('e');
      if (!blob.startsWith(LINK_PREFIX)) throw new Error('Unsupported encrypted details in link.');
      return Object.assign(base, { locked: true, unlockDigits: parseInt(p.get('c'), 10), blob });
    }
    return Object.assign(base, parseSecret({ site: p.get('site') || '', u: p.get('u') || '', s: p.get('s') || '' }));
  }

  // parseExtras reads the fields a driver adds to a sign-in. Each is a secret of a plain name, shown as a password input: a link can
  // not make this page ask for anything but secrets under names it does not use itself, nor show an image or a sentence of its own
  // above an input (the label is cut and is text only).
  function parseExtras(text) {
    let raw;
    try { raw = JSON.parse(new TextDecoder().decode(b64urlToBytes(text || ''))); }
    catch (e) { throw new Error('Bad field list in link.'); }
    if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_FIELDS) throw new Error('Bad field list in link.');
    const seen = new Set();
    return raw.map((f) => {
      if (!f || !EXTRA_NAME.test(f.name || '') || RESERVED_NAMES.has(f.name) || seen.has(f.name)) throw new Error('Bad field name in link.');
      if (f.secret !== true || f.image) throw new Error('Bad field in link.');
      seen.add(f.name);
      return { name: f.name, label: String(f.label || f.name).slice(0, 60), type: 'password', ac: 'off', image: '' };
    });
  }

  // parseSecret validates the parameters that are hidden in an encrypted link: the site name, the tunnel address and the
  // one-shot password. It is the same check whether they came in the clear or out of the unlocked blob.
  function parseSecret(x) {
    let apiUrl;
    try { apiUrl = new URL(x.u || ''); } catch (e) { throw new Error('Bad API address in link.'); }
    const zulip = isZulipHook(apiUrl);
    if (apiUrl.username || apiUrl.password || (apiUrl.search && !zulip) || apiUrl.hash) throw new Error('Bad API address in link.');
    if (apiUrl.protocol !== 'https:' && apiUrl.protocol !== 'http:') throw new Error('Bad API address in link.');
    // A page served over https cannot talk to plain http (mixed content); say so instead of failing later.
    if (apiUrl.protocol === 'http:' && location.protocol === 'https:') {
      throw new Error('This link points at an http address, which an https page cannot use. Open the page from a local copy (login page) or use an https tunnel.');
    }
    let password;
    try { password = typeof x.s === 'string' ? b64urlToBytes(x.s) : x.s; } catch (e) { password = new Uint8Array(0); }
    if (!password || password.length !== PASSWORD_BYTES) throw new Error('The link is incomplete (no one-time seal password).');
    return { site: String(x.site || '').slice(0, 200), api: apiUrl.href.replace(/\/+$/, ''), zulip, origin: apiUrl.origin, password,
      authorize: typeof x.a === 'string' ? x.a : '', authorizeHost: typeof x.h === 'string' ? x.h : '' };
  }

  // isZulipHook says whether an address is an incoming webhook of a Zulip server, with a key, a channel and a topic and nothing else.
  // The encrypted answer is left there, for securl to fetch.
  function isZulipHook(u) {
    const q = [...u.searchParams.keys()].sort().join();
    return u.protocol === 'https:' && u.pathname === '/api/v1/external/json' && q === 'api_key,stream,topic';
  }

  // oauthLink decides whether an address may be shown as a link, and what to show. It is the one place on this page where text that came
  // out of a link becomes something a person can click, so it is strict and says no by default. The address must be https, have no
  // user name or password, no part after #, no space, tab, newline or backslash, a host that is exactly the one the link says it must
  // be at (and the same port, if that names one), and a length a person can read. What comes back is built by the browser's own URL
  // parser from the address, and is compared with the text: an address that the parser would change (a different host after a
  // backslash, an encoded dot) is refused, not corrected.
  const MAX_AUTHORIZE = 2000;
  const HOST_NAME = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$/;
  function oauthLink(address, host) {
    if (typeof address !== 'string' || typeof host !== 'string') return { ok: false, why: 'The link has no address to open.' };
    if (address.length === 0 || address.length > MAX_AUTHORIZE) return { ok: false, why: 'The address in the link is empty or too long to read.' };
    if (!HOST_NAME.test(host)) return { ok: false, why: 'The host named in the link is not a host name.' };
    if (/[\s\\\u0000-\u001f\u007f]/.test(address)) return { ok: false, why: 'The address in the link has a space, a line break or a backslash in it.' };
    let u;
    try { u = new URL(address); } catch (e) { return { ok: false, why: 'The address in the link is not an address.' }; }
    if (u.protocol !== 'https:') return { ok: false, why: 'The address in the link is not https.' };
    if (u.username || u.password) return { ok: false, why: 'The address in the link has a user name or a password in it.' };
    if (u.hash || address.includes('#')) return { ok: false, why: 'The address in the link has a part after # in it.' };
    if (u.host.toLowerCase() !== host) return { ok: false, why: 'The address in the link is not at the host that the link names (' + host + ').' };
    if (u.href !== address) return { ok: false, why: 'The address in the link is not written the way a browser reads it, so it is not shown.' };
    return { ok: true, href: u.href, host: u.host };
  }

  // ---- unlocking an encrypted link ----

  // linkKeys derives, from the unlock code, the key that opens a slot (PBKDF2 then HKDF), bound to the clear part of the
  // link so that a blob cut out of one link does not open in another.
  async function linkKeys(subtle, code, c) {
    const ctxText = c.fpr + '|' + c.mode + '|' + c.round;
    const salt = new Uint8Array(await subtle.digest('SHA-256', textBytes(LINK_LABEL + '|' + ctxText)));
    const base = await subtle.importKey('raw', textBytes(code), 'PBKDF2', false, ['deriveBits']);
    const stretched = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: FACTOR_ITERATIONS }, base, 256));
    const hbase = await subtle.importKey('raw', stretched, 'HKDF', false, ['deriveBits']);
    const hsalt = new Uint8Array(await subtle.digest('SHA-256', textBytes(LINK_LABEL)));
    const slotKey = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: hsalt, info: textBytes(LINK_LABEL + '|slot|' + ctxText) }, hbase, 256));
    return { stretched, slotKey, ctxText };
  }

  // openLink returns the parameters hidden in the blob, or null if the code does not open it. Every failure is the same
  // null: a wrong code, a damaged blob and a blob from another link cannot be told apart, and the page does not guess.
  async function openLink(blob, code, c) {
    const subtle = await importPassword();
    let raw;
    try { raw = b64urlToBytes(blob.slice(LINK_PREFIX.length)); } catch (e) { return null; }
    if (raw.length < 1) return null;
    const n = raw[0];
    if (n < 1 || n > LINK_MAX_SLOTS || raw.length < 1 + n * LINK_SLOT + LINK_IV + 16) return null;
    const keys = await linkKeys(subtle, code, c);
    const slotKey = await subtle.importKey('raw', keys.slotKey, { name: 'AES-GCM' }, false, ['decrypt']);
    let linkKey = null;
    for (let i = 0; i < n; i++) {
      const slot = raw.slice(1 + i * LINK_SLOT, 1 + (i + 1) * LINK_SLOT);
      try {
        linkKey = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: slot.slice(0, LINK_IV), additionalData: textBytes(LINK_LABEL + '|slot|' + keys.ctxText), tagLength: 128 }, slotKey, slot.slice(LINK_IV)));
        break;
      } catch (e) { /* not this slot's code: try the next */ }
    }
    if (!linkKey) return null;
    const body = raw.slice(1 + n * LINK_SLOT);
    let plain;
    try {
      const bk = await subtle.importKey('raw', linkKey, { name: 'AES-GCM' }, false, ['decrypt']);
      plain = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: body.slice(0, LINK_IV), additionalData: textBytes(LINK_LABEL + '|body|' + keys.ctxText), tagLength: 128 }, bk, body.slice(LINK_IV)));
    } catch (e) { return null; } finally { linkKey.fill(0); }
    try {
      const j = JSON.parse(new TextDecoder().decode(plain));
      return { site: j.site, u: j.u, s: j.s, a: j.a, h: j.h };
    } catch (e) { return null; } finally { plain.fill(0); }
  }

  // Test hook: the keys derived from fixed inputs, so that the byte-exact vectors can be checked in a real browser.
  window.__linkSelfCheck = async (code, fpr, mode, round) => {
    const subtle = await importPassword();
    const k = await linkKeys(subtle, code, { fpr, mode, round });
    return { linkStretched: hex(k.stretched), linkSlotKey: hex(k.slotKey) };
  };

  // lockConnections narrows the page's Content-Security-Policy to the one tunnel origin named in the link.
  // Policies only ever add up, so from here on nothing on this page can send data anywhere else.
  function lockConnections(origin) {
    const m = document.createElement('meta');
    m.httpEquiv = 'Content-Security-Policy';
    m.content = "connect-src " + origin;
    document.head.appendChild(m);
  }

  // renderOAuth shows the address of the step that has one, or says why not and shows nothing to submit. The link element is made here,
  // after the check, from the address the check returned and from text that is fixed in this file: nothing about it comes from the link
  // but the address itself, and an address that fails the check is never shown, not even as plain text.
  function renderOAuth(c, isOAuth) {
    const boxEl = $('oauth');
    boxEl.hidden = true;
    $('oauth-url').textContent = '';
    $('oauth-host').textContent = '';
    $('oauth-link').textContent = '';
    if (!isOAuth) return;
    const r = oauthLink(c.authorize, c.authorizeHost);
    if (!r.ok) {
      $('main').hidden = true;
      say(r.why + ' Do not continue: ask the AI agent for a new login.', 'bad');
      return;
    }
    $('oauth-host').textContent = r.host;
    $('oauth-url').textContent = r.href;
    const a = document.createElement('a');
    a.href = r.href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.textContent = 'Open the sign-in address';
    $('oauth-link').append(a);
    boxEl.hidden = false;
  }

  // Only this trusted page defines the choices. The link supplies neither
  // a shared login name nor a list of accounts to send to a new site.
  function credentialMenu(mode) {
    const menu = $('credential-menu');
    menu.replaceChildren();
    ctx.editFields = [];
    const setup = mode === 'credential_setup' || mode === 'credential_replace';
    if (!setup && mode !== 'daily_approval') return;
    const shared = ctx.mode === 'shared_approval';
    const label = document.createElement('label');
    label.htmlFor = 'f-login_action';
    label.textContent = setup ? 'Sign in with' : 'Manage access';
    const choice = document.createElement('select');
    choice.id = label.htmlFor;
    choice.autocomplete = 'off';
    choice.add(new Option(setup ? 'Username and password' : 'Approve this site', ''));
    if (shared) {
      choice.add(new Option('Update shared username and password', 'ROTATE'));
    } else {
      choice.add(new Option(setup ? 'Create a shared login' : 'Share this saved login', 'SHARE'));
      choice.add(new Option('Use an existing shared login', 'JOIN'));
    }
    if (!setup) {
      choice.add(new Option('Save or replace TOTP for this site', 'SET_TOTP'));
      choice.add(new Option('Remove TOTP from this site', 'CLEAR_TOTP'));
    }
    const detail = document.createElement('div');
    menu.append(label, choice, detail);
    function field(name, title, type = 'password') {
      const l = document.createElement('label');
      const input = document.createElement('input');
      input.id = l.htmlFor = 'f-' + name;
      input.type = type;
      input.autocomplete = 'off';
      input.spellcheck = false;
      input.setAttribute('autocapitalize', 'off');
      l.textContent = title;
      detail.append(l, input);
      ctx.editFields.push({ name, label: title, type });
    }
    function update() {
      const action = choice.value;
      detail.replaceChildren();
      ctx.editFields = [];
      if (setup) {
        for (const name of ['username', 'password']) {
          const input = $('f-' + name);
          input.disabled = input.hidden = input.labels[0].hidden = action === 'JOIN';
          if (input.disabled) input.value = '';
        }
        const remember = $('f-remember');
        if (remember) {
          remember.checked = !!action;
          remember.dispatchEvent(new Event('change'));
        }
      } else {
        $('replace-credentials').hidden = $('forget-credentials').hidden = !!action;
        $('submit').textContent = action ? 'Save and authorize' : 'Approve';
      }
      const note = document.createElement('p');
      detail.append(note);
      if (action === 'SHARE' || action === 'JOIN') {
        note.textContent = action === 'JOIN'
          ? 'The shared username and password will be sent to the sign-in destination shown above. Verify it before continuing. TOTP stays local to this site.'
          : 'Choose a unique name in this vault. Only sites you explicitly link will share the username and password.';
        field('login_name', 'Shared login name', 'text');
      } else if (action === 'ROTATE') {
        note.textContent = 'This changes the login for every linked site. Other sites will need fresh approval. Each keeps its TOTP.';
        field('username', 'Shared username', 'text');
        field('password', 'New shared password');
      } else if (action === 'SET_TOTP') {
        note.textContent = 'Save this authenticator setup secret in the vault for this site only. Your username and password stay the same.';
        field('totp_secret', 'Upstream TOTP setup secret (Base32)');
      } else if (action === 'CLEAR_TOTP') {
        note.textContent = 'A fresh code may be required. This removes the saved secret after sign-in and leaves upstream two-factor authentication enabled.';
      }
    }
    choice.addEventListener('change', update);
    if (mode === 'credential_setup') $('f-remember').addEventListener('change', () => {
      if (!$('f-remember').checked && choice.value) {
        choice.value = '';
        update();
      }
    });
    update();
  }

  function render() {
    $('paste').hidden = true;
    $('main').hidden = false;
    const shown = ctx.mode === 'custom' ? null : baseOf(ctx.mode);
    const label = ctx.mode === 'custom' ? 'Additional information' : shown.label;
    const fixed = ctx.mode !== 'custom' && shown.fixedTitle;
    // an extras step behaves, everywhere below, as the step it extends
    const mode = ctx.mode !== 'custom' && MODES[ctx.mode].base ? MODES[ctx.mode].base : ctx.mode;
    // A fixed step shows no text that came from the link: not even the site name, which an attacker could write a sentence into.
    const managed = ['credential_setup', 'credential_replace', 'credential_totp', 'daily_approval'].includes(mode);
    const grant = managed ? /^(https:\/\/[^\s]+)(?: \| Identity provider: (https:\/\/[^\s]+))? \| Grant: ([0-9.hmsµun]+)$/.exec(ctx.site) : null;
    if (managed && !grant) throw new Error('Missing or invalid authorization duration. Ask for a new login.');
    const siteLabel = grant ? grant[1] : ctx.site;
    $('d-duration-label').hidden = $('d-duration').hidden = !grant;
    $('d-duration').textContent = grant ? grant[3] : '';
    $('d-idp-label').hidden = $('d-idp').hidden = !(grant && grant[2]);
    $('d-idp').textContent = grant && grant[2] ? grant[2] : '';
    document.title = fixed ? label : label + ' - ' + (siteLabel || 'Login');
    $('title').textContent = fixed ? label : label + ' - ' + (siteLabel || 'site');
    $('d-site').textContent = fixed ? 'The login vault (everything login keeps)' : (siteLabel || '(not given)');
    $('d-mode').textContent = label + ' (step ' + ctx.round + ')';
    $('d-host').textContent = new URL(ctx.api).host + (ctx.zulip ? ' (Zulip)' : '');
    $('d-fpr').textContent = grouped(ctx.fpr);
    // The same last 16 hex digits appear in the link message ("Key").
    $('d-code').textContent = grouped(ctx.fpr.slice(-16));
    $('verified').checked = false;
    $('submit').disabled = true;

    const box = $('fields');
    box.textContent = '';
    renderOAuth(ctx, shown && shown.oauth);
    if (shown && shown.oauth && $('oauth').hidden) return; // an address that is not shown is not a step the person can take
    if (mode === 'credential_setup' || mode === 'credential_replace' || mode === 'daily_approval') {
      const note = document.createElement('p');
      note.textContent = mode === 'daily_approval'
        ? 'Approve access for the duration shown above using saved credentials. Update or forget them if needed. Reject does not create or extend a grant. To end an existing grant, close the session or forget the credentials.'
        : (mode === 'credential_replace'
          ? 'After sign-in this site will use the selected login. Enter a username and password for a private login. Leave Remember TOTP unchecked to keep the saved secret for the same authentication configuration. Select it to replace the secret.'
          : 'Remember credentials saves your username and password in the encrypted vault after successful sign-in. Remember TOTP is a separate optional choice: select it only if you want to save your authenticator setup secret. The first grant lasts for the duration shown above.');
      box.append(note);
    }
    if (mode === 'credential_totp') {
      const note = document.createElement('p');
      note.textContent = 'Enter a one-time code, or select Remember TOTP to save your authenticator setup secret and generate future codes automatically. One-time codes are never saved.';
      box.append(note);
    }
    $('submit').textContent = mode === 'daily_approval' ? 'Approve' : (mode === 'credential_replace' ? 'Replace and authorize' : (mode === 'credential_setup' ? 'Sign in' : 'Submit'));
    $('replace-credentials').hidden = mode !== 'daily_approval';
    $('forget-credentials').hidden = mode !== 'daily_approval';
    ctx.fields.forEach((f) => {
      const l = document.createElement('label');
      l.htmlFor = 'f-' + f.name;
      l.textContent = f.label;
      box.append(l);
      if (f.image) {
        const img = document.createElement('img');
        img.className = 'captcha';
        img.alt = 'Captcha image: enter its answer in the field below';
        img.src = f.image; // validated as a base64 png/jpeg/gif data URL when the link was parsed
        box.append(img);
      }
      const inp = document.createElement('input');
      inp.id = 'f-' + f.name;
      inp.name = f.name;
      inp.type = f.type;
      inp.autocomplete = f.ac; // off: password managers must not file site passwords under this page's origin
      inp.spellcheck = false;
      inp.setAttribute('autocapitalize', 'off');
      inp.setAttribute('autocorrect', 'off');
      if (f.numeric) inp.inputMode = 'numeric';
      box.append(inp);
      if (f.requires || f.unless) {
        const controller = $('f-' + (f.requires || f.unless));
        const update = () => {
          const selected = !controller.disabled && controller.checked;
          const enabled = f.requires ? selected : !selected;
          // Keep the optional TOTP checkbox visible but unavailable until
          // password storage is selected. Hide only its secret input.
          l.hidden = inp.hidden = f.type !== 'checkbox' && !enabled;
          inp.disabled = !enabled;
          if (!enabled) {
            if (f.type === 'checkbox') {
              inp.checked = false;
            } else {
              inp.value = '';
            }
          }
          inp.dispatchEvent(new Event('change'));
        };
        controller.addEventListener('change', update);
        update();
      }
    });
    $('replace-credentials').textContent = ctx.mode === 'shared_approval' ? 'Switch login for this site' : 'Update username and password';
    credentialMenu(mode);
    if (ctx.factorDigits > 0) {
      const l = document.createElement('label');
      l.htmlFor = 'f-seal-factor';
      l.textContent = 'Sealing code (' + ctx.factorDigits + ' digits, from your authenticator)';
      box.append(l);
      const inp = document.createElement('input');
      inp.id = 'f-seal-factor';
      inp.type = 'password';
      inp.autocomplete = 'off';
      inp.inputMode = 'numeric';
      inp.maxLength = ctx.factorDigits;
      inp.spellcheck = false;
      box.append(inp);
    }
    setBusy(false);
    $('verified').focus();
  }

  function randomHex(n) {
    const b = new Uint8Array(n);
    crypto.getRandomValues(b);
    return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  }

  const textBytes = (t) => new TextEncoder().encode(t);

  function bytesToB64url(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  // seal wraps the plaintext in AES-256-GCM under a key derived (HKDF-SHA256) from the round's one-shot password.
  // The key depends on site, step and round, and the additional data also on the nonce, so a sealed value cannot be
  // replayed into another round or site. A fresh random 12-byte IV is used every time. Wire format:
  // "v1." + base64url(IV || ciphertext || tag), exactly what package seal on the server opens.
  async function importPassword() {
    const subtle = (crypto && crypto.subtle) || null;
    if (!subtle) throw new Error('This browser cannot do the extra encryption step (WebCrypto is unavailable). Use a current browser over https or a local copy of the page.');
    return subtle;
  }

  const hex = (bytes) => Array.from(bytes, (x) => x.toString(16).padStart(2, '0')).join('');

  // stretchFactor = PBKDF2-HMAC-SHA256(code, salt = one-shot password, 200000 iterations) -> 32 bytes.
  async function stretchFactor(subtle, password, factor) {
    const base = await subtle.importKey('raw', textBytes(factor), 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: password, iterations: FACTOR_ITERATIONS }, base, 256));
  }

  // deriveRaw returns the AES key bytes (and the intermediate values) for the given inputs; seal uses it, and so does
  // the page's self-check in the tests, which compares it byte for byte with the server's derivation.
  async function deriveRaw(subtle, password, factor, site, mode, round) {
    const out = {};
    const concat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; };
    const hkdf = async (ikm, label) => {
      const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
      const salt = new Uint8Array(await subtle.digest('SHA-256', textBytes(label)));
      const info = textBytes(label + '|' + site + '|' + mode + '|' + round);
      return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, base, 256));
    };
    out.plainKey = await hkdf(password, SEAL_LABEL);
    if (factor) {
      out.stretched = await stretchFactor(subtle, password, factor);
      out.key = await hkdf(concat(password, out.stretched), SEAL_LABEL_FACTOR);
    } else {
      out.key = out.plainKey;
    }
    return out;
  }

  // seal wraps the plaintext in AES-256-GCM under a key derived (HKDF-SHA256) from the round's one-shot password and,
  // when the link asks for it, the person's second-factor code. The key depends on site, step and round, and the
  // additional data also on the nonce, so a sealed value cannot be replayed into another round or site. A fresh
  // random 12-byte IV is used every time. Wire format: prefix + base64url(IV || ciphertext || tag) with prefix "v1."
  // (no factor) or "v2." (with the factor), exactly what package seal on the server opens.
  async function seal(plaintext, nonce, factor) {
    const subtle = await importPassword();
    const derived = await deriveRaw(subtle, ctx.password, factor, ctx.site, ctx.mode, ctx.round);
    const key = await subtle.importKey('raw', derived.key, { name: 'AES-GCM' }, false, ['encrypt']);
    const label = factor ? SEAL_LABEL_FACTOR : SEAL_LABEL;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const additional = textBytes(label + '|' + ctx.site + '|' + ctx.mode + '|' + ctx.round + '|' + nonce);
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: additional, tagLength: 128 }, key, textBytes(plaintext)));
    const out = new Uint8Array(iv.length + ct.length);
    out.set(iv, 0);
    out.set(ct, iv.length);
    return (factor ? SEAL_PREFIX_FACTOR : SEAL_PREFIX) + bytesToB64url(out);
  }

  // Test hook: the keys derived from fixed inputs, so that the byte-exact vectors can be checked in a real browser.
  window.__sealSelfCheck = async (password, factor, site, mode, round) => {
    const subtle = await importPassword();
    const pw = Uint8Array.from(password.match(/../g).map((h) => parseInt(h, 16)));
    const d = await deriveRaw(subtle, pw, factor, site, mode, round);
    return { stretched: d.stretched ? hex(d.stretched) : '', plainKey: hex(d.plainKey), key: hex(d.key) };
  };

  async function send(action, fields, reason) {
    const nonce = randomHex(16);
    let factor = '';
    if (ctx.factorDigits > 0) {
      factor = ($('f-seal-factor') || { value: '' }).value.trim();
      if (!new RegExp('^[0-9]{' + ctx.factorDigits + '}$').test(factor)) {
        throw new Error('Type the ' + ctx.factorDigits + '-digit sealing code from your authenticator.');
      }
    }
    const payload = JSON.stringify({
      action, fields: fields || {}, reason: reason || '', nonce,
      ts: Math.floor(Date.now() / 1000), mode: ctx.mode, round: ctx.round,
    });
    const envelope = JSON.stringify({ sealed: await seal(payload, nonce, factor), nonce });
    const message = await openpgp.createMessage({ text: envelope });
    const armored = await openpgp.encrypt({ message, encryptionKeys: ctx.key, format: 'armored' });
    if (ctx.zulip) { await leaveInZulip(armored); return; }
    const submit = ctx.api + '/submit?mode=' + encodeURIComponent(ctx.mode) + '&round=' + ctx.round;
    let resp;
    try {
      resp = await fetch(submit, {
        method: 'POST', body: armored, headers: { 'Content-Type': 'text/plain' },
        cache: 'no-store', referrerPolicy: 'no-referrer', credentials: 'omit', redirect: 'error',
      });
    } catch (e) {
      throw staleLinkError();
    }
    // A replaced tunnel may reach a different server or a gateway with no upstream.
    if (resp.status === 404 || resp.status === 502) {
      throw staleLinkError();
    }
    if (!resp.ok) {
      let detail = '';
      try { detail = String((await resp.json()).error || '').slice(0, 120); } catch (e) { /* ignore */ }
      throw new Error('The login server refused the submission (' + resp.status + (detail ? ': ' + detail : '') + ').');
    }
  }

  const ZULIP_MAX = 9500; // a longer message is cut by Zulip, and then cannot be opened
  const ZULIP_TRIES = 4;

  // leaveInZulip posts the encrypted answer to the channel. Posting it again after a failure is safe: securl takes the first one that
  // opens, and only one. text/plain keeps the browser from asking the server for permission first, which Zulip refuses here.
  async function leaveInZulip(armored) {
    const body = JSON.stringify({ securl: armored });
    if (body.length > ZULIP_MAX) throw new Error('What you typed is too long to be sent through Zulip.');
    for (let i = 1; ; i++) {
      let resp = null;
      try {
        resp = await fetch(ctx.api, {
          method: 'POST', body, headers: { 'Content-Type': 'text/plain' },
          cache: 'no-store', referrerPolicy: 'no-referrer', credentials: 'omit', redirect: 'error',
        });
      } catch (e) { /* not reached, or the reply was lost */ }
      if (resp && resp.ok) return;
      if (resp && resp.status < 500 && resp.status !== 429) {
        let detail = '';
        try { detail = String((await resp.json()).msg || '').slice(0, 120); } catch (e) { /* ignore */ }
        throw new Error('Zulip refused the answer (' + resp.status + (detail ? ': ' + detail : '') + '). Ask the owner of securl to run: securl doctor -send');
      }
      if (i >= ZULIP_TRIES) throw new Error('Could not reach Zulip. Check your connection and submit again.');
      say('Zulip did not answer. Trying again...');
      await new Promise((r) => setTimeout(r, 1000 * i));
    }
  }

  // The answer may have arrived even if the reply was lost. Never retry automatically.
  function staleLinkError() {
    return new Error('Could not reach the login server. This link may be out of date. ' +
      'If the AI agent has already told you that it is done, there is nothing more to do. ' +
      'Otherwise, open the newest link in DingTalk or Zulip and try again.');
  }

  const POLL_MS = 1500;
  const POLL_MAX = 400;
  const POLL_MAX_FAILURES = 8;

  async function poll() {
    const statusUrl = ctx.api + '/status';
    let failures = 0;
    for (let i = 0; i < POLL_MAX; i++) {
      await new Promise((r) => setTimeout(r, POLL_MS));
      let st;
      try {
        const resp = await fetch(statusUrl, { cache: 'no-store', referrerPolicy: 'no-referrer', credentials: 'omit', redirect: 'error' });
        st = await resp.json();
        failures = 0;
      } catch (e) {
        if (++failures >= POLL_MAX_FAILURES) {
          say('Lost contact with the login server. Your answer may still have been received; check with the AI agent.', 'bad');
          return;
        }
        continue;
      }
      const text = typeof st.message === 'string' ? st.message.slice(0, 300) : '';
      switch (st.state) {
        case 'done': say('Done. You can close this page.' + (text ? '\n' + text : ''), 'ok'); return;
        case 'failed': say('Login failed.' + (text ? '\n' + text : ''), 'bad'); return;
        case 'rejected': say('Rejected. The AI agent has been told.', 'ok'); return;
        case 'next_round': say('Another step is needed. Check DingTalk or Zulip for a new link.' + (text ? '\n' + text : ''), 'ok'); return;
        default: say('Working...');
      }
    }
    say('Stopped waiting for a result.', 'bad');
  }

  function setBusy(on) {
    busy = on;
    const choice = $('credential-menu').querySelector('select');
    if (choice) choice.disabled = on;
    $('submit').disabled = on || !$('verified').checked;
    $('replace-credentials').disabled = $('forget-credentials').disabled = on || !$('verified').checked;
    $('reject').disabled = on;
    $('reject-cancel').disabled = on;
  }

  function showRejectBox(show) {
    $('reject-box').hidden = !show;
    $('reject-cancel').hidden = !show;
    $('reject').textContent = show ? 'Confirm reject' : 'Reject';
    if (show) {
      $('reason').focus();
      say('Optionally tell the AI agent why, then press "Confirm reject".');
    } else {
      say('');
    }
  }

  async function run(action, decision = 'APPROVE') {
    if (busy) return;
    let fields = {};
    let reason = '';
    if (action === 'submit') {
      if (!$('verified').checked) return;
      const edit = $('credential-menu').querySelector('select')?.value || '';
      if (ctx.mode === 'daily_approval' || ctx.mode === 'shared_approval') {
        fields.confirm = decision === 'APPROVE' && edit ? edit : decision;
        if (fields.confirm === 'SET_TOTP') fields.remember_totp = 'yes';
        const warnings = {
          CLEAR_TOTP: 'Remove the saved TOTP secret for this site?',
          ROTATE: 'Change the username and password for all linked sites?',
          JOIN: 'Send the shared login to the sign-in destination shown above?'
        };
        if (warnings[fields.confirm] && !window.confirm(warnings[fields.confirm])) return;
      } else if (edit) {
        fields.login_action = edit;
        if (edit === 'JOIN' && !window.confirm('Send the shared login to the sign-in destination shown above?')) return;
      }
      for (const f of ctx.fields.concat(ctx.editFields)) {
        const input = $('f-' + f.name);
        if (input.disabled) continue;
        if (f.type === 'checkbox') {
          fields[f.name] = input.checked ? 'yes' : 'no';
          continue;
        }
        const v = input.value;
        if (v === '' && !f.optional) {
          say('Please fill in: ' + f.label + '.', 'bad');
          $('f-' + f.name).focus();
          return;
        }
        if (v !== '' || !f.optional) fields[f.name] = v;
      }
      if (edit && fields.login_name && !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/.test(fields.login_name)) {
        say('Use 1–64 letters, digits, dots, dashes or underscores. Start with a letter or digit.', 'bad');
        return;
      }
      if (ctx.mode === 'credential_totp' && (!!fields.totp_secret?.trim() === !!fields.code?.trim())) {
        say('Enter either the setup secret or a one-time code, not both.', 'bad');
        return;
      }
      if (ctx.factorDigits > 0 && !/^[0-9]+$/.test((($('f-seal-factor') || { value: '' }).value || '').trim())) {
        say('Type the ' + ctx.factorDigits + '-digit sealing code from your authenticator.', 'bad');
        $('f-seal-factor').focus();
        return;
      }
    } else {
      reason = $('reason').value.trim().slice(0, 500);
    }
    setBusy(true);
    try {
      say('Encrypting and sending...');
      await send(action, fields, reason);
      $('form').querySelectorAll('input,textarea').forEach((e) => { e.value = ''; e.disabled = true; });
      fields = null;
      if (ctx.zulip) {
        say('Sent. You can close this page: the result comes as a message in Zulip.', 'ok');
        return;
      }
      say('Sent. Waiting for the result...');
      await poll();
    } catch (e) {
      say(String((e && e.message) || e), 'bad');
      setBusy(false);
    }
  }

  // start accepts a link. A plain link goes straight to the form. An encrypted link first shows only the key code (what
  // the person compares with the message) and the unlock box: nothing about the site or the tunnel is shown, and the page
  // may not yet talk to any address, until the right code has been typed.
  async function start(raw) {
    const p = paramsFrom(raw);
    $('app').hidden = true;
    if (p.has('as') && offerApp(raw, p.get('v') === LINK_VERSION_APP)) return;
    try {
      const parsed = await parse(p);
      if (parsed.locked) {
        ctx = parsed;
        showLocked();
        return;
      }
      ctx = parsed;
      lockConnections(ctx.origin);
      render();
    } catch (e) {
      ctx = null;
      $('main').hidden = true;
      $('unlock').hidden = true;
      $('paste').hidden = false;
      say(String((e && e.message) || e), 'bad');
    }
  }

  // ---- the paired app ----
  // appAddress is the address that opens the Securl Approver app with this link, or '' for text that is not a link's fragment. The
  // text is handed over unchanged: the app checks the signature over exactly these characters.
  function appAddress(raw) {
    raw = raw.replace(/^#/, '');
    return /^[A-Za-z0-9%&=._~*+-]+$/.test(raw) ? 'securl-approver://request?' + raw : '';
  }
  // ---- end of the paired app ----

  // offerApp shows the button that opens the app. It says whether the page has nothing more to do: only the app can answer this link.
  function offerApp(raw, only) {
    const address = appAddress(raw);
    if (!address) return false;
    $('app-only').hidden = !only;
    $('app-too').hidden = only;
    $('app-link').href = address;
    $('app-copy').onclick = async () => {
      try { await navigator.clipboard.writeText(address); say('Copied. Open the app and press Paste.'); }
      catch (e) { say('This browser does not let the page copy. Copy the link from the message instead.', 'bad'); }
    };
    $('app').hidden = false;
    if (only) {
      ctx = null;
      $('paste').hidden = $('main').hidden = $('unlock').hidden = true;
      document.title = $('title').textContent = 'Open in the app';
      $('sub').textContent = 'You paired a phone with securl, so this request is answered in the Securl Approver app.';
    }
    return only;
  }

  function showLocked() {
    $('paste').hidden = true;
    $('main').hidden = true;
    $('unlock').hidden = false;
    document.title = 'Unlock - Login';
    $('title').textContent = 'Unlock this login';
    $('u-code').textContent = grouped(ctx.fpr.slice(-16));
    $('u-digits').textContent = String(ctx.unlockDigits);
    $('unlock-code').maxLength = ctx.unlockDigits;
    $('unlock-code').value = '';
    $('unlock-code').focus();
    say('');
  }

  let unlocking = false;
  async function unlock() {
    if (unlocking || !ctx || !ctx.locked) return;
    const code = $('unlock-code').value.trim();
    if (!new RegExp('^[0-9]{' + ctx.unlockDigits + '}$').test(code)) {
      say('Type the ' + ctx.unlockDigits + '-digit unlock code from your authenticator.', 'bad');
      $('unlock-code').focus();
      return;
    }
    unlocking = true;
    $('unlock-go').disabled = true;
    say('Unlocking...');
    try {
      const opened = await openLink(ctx.blob, code, { fpr: ctx.fpr, mode: ctx.mode, round: ctx.round });
      if (!opened) {
        // One message for every failure: a wrong code, a damaged blob and another link's blob look the same, and the
        // page does not guess which it is.
        say('The details of this login could not be unlocked. Check the code (it changes every few minutes) and try again, or ask the AI agent for a new login.', 'bad');
        return;
      }
      let secret;
      try { secret = parseSecret(opened); } catch (e) { say(String((e && e.message) || e), 'bad'); return; }
      ctx = Object.assign({}, ctx, secret, { locked: false });
      ctx.blob = '';
      $('unlock-code').value = '';
      $('unlock').hidden = true;
      lockConnections(ctx.origin);
      render();
      // render() may have refused the step (an address it will not show) and said why: that message is the answer, not to be cleared.
      if (!$('msg').classList.contains('bad')) say('');
    } finally {
      unlocking = false;
      $('unlock-go').disabled = false;
    }
  }

  $('form').addEventListener('submit', (ev) => { ev.preventDefault(); run('submit'); });
  $('unlock-go').addEventListener('click', () => { unlock(); });
  $('unlock-code').addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); unlock(); } });
  $('verified').addEventListener('change', () => setBusy(busy));
  $('replace-credentials').addEventListener('click', () => run('submit', 'REPLACE'));
  $('forget-credentials').addEventListener('click', () => {
    if (window.confirm('Permanently forget the stored credentials for this site?')) run('submit', 'FORGET');
  });
  $('reject').addEventListener('click', () => {
    if ($('reject-box').hidden) showRejectBox(true); else run('reject');
  });
  $('reject-cancel').addEventListener('click', () => showRejectBox(false));
  $('use-link').addEventListener('click', () => {
    const v = $('link').value.trim();
    const i = v.indexOf('#');
    $('link').value = ''; // the link carries the key and tunnel address: do not leave it in the page
    if (i < 0) { say('That does not look like a login link.', 'bad'); return; }
    say('');
    start(v.slice(i));
  });

  if (location.hash.length > 1) {
    const raw = location.hash;
    history.replaceState(null, '', location.pathname + location.search);
    start(raw);
  } else {
    $('paste').hidden = false;
  }
})();
