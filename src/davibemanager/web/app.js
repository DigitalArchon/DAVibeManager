"use strict";
/* DA Vibe Manager's window. The assistant works in its sandbox; nothing it asks for runs on this
   computer until the user clicks Run on its card, and its output goes back only when they send it
   (or, if they chose so in Settings, automatically and redacted). */

// ------------------------------------------------------------------ token & helpers

const DESKTOP = (() => {
  const fromUrl = new URLSearchParams(location.search).get("desktop") === "1";
  try {
    if (fromUrl) sessionStorage.setItem("dvm-desktop", "1");
    return fromUrl || sessionStorage.getItem("dvm-desktop") === "1";
  } catch { return fromUrl; }
})();

// The window's token: given in the app window's address (?t=, which no command line shows), or in the fragment of
// the address printed to open by hand (#t=, which a browser never sends; until Nov 2026 that was ?t= too, and the
// page read no other); in a browser the app opened, exchanged once for the one-time code its address carries (#c=:
// what a browser is opened with is on its command line, for every user of this computer to read; app.py
// browser_opener). Kept for this tab, and the address cleared of all of them. (DA Toolkit's.)
const LAUNCH = /(?:^#|&)c=([\w-]+)/.exec(location.hash || "")?.[1] || null;
let TOKEN = (() => {
  const fromUrl = new URLSearchParams(location.search).get("t") || new URLSearchParams((location.hash || "").slice(1)).get("t");
  try {
    if (fromUrl) sessionStorage.setItem("dvm-token", fromUrl);
    const t = fromUrl || sessionStorage.getItem("dvm-token");
    history.replaceState(null, "", "/");
    return t;
  } catch { return fromUrl; }
})();

async function launchToken(code) {
  const res = await fetch("/api/launch", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }) });
  let data = {};
  try { data = await res.json(); } catch { /* empty */ }
  if (!res.ok || !data.token) throw new Error(data.error || data.detail || `${res.status} ${res.statusText}`);
  try { sessionStorage.setItem("dvm-token", data.token); } catch { /* kept for this page only */ }
  return data.token;
}

// the colours: remembered from last time so the window opens in them, then taken from Settings
function applyTheme(theme) {
  document.documentElement.dataset.theme = theme || "dark";
  try { localStorage.setItem("dvm-theme", theme || "dark"); } catch { /* not kept */ }
}
try { applyTheme(localStorage.getItem("dvm-theme") || "dark"); } catch { applyTheme("dark"); }

const S = { state: null, live: null, liveText: "", thinking: false, panel: null, imgs: new Map(), editing: null, files: [] };

// The page's own elements, found once, as this script starts: before anything the assistant, a web
// page or an app's notes wrote is on the page. A lookup by id is answered from here, so an element
// that came later with the same id (none should: md() makes none) can never stand in for the chat
// box, the panel or the dialogs. $("#input") is one of them and $("#panel-body [data-section=sync]")
// is looked for inside one; $(selector, root) looks inside an element the caller holds. Nothing is
// looked for across the whole page, where the chat comes before the box to type in, the panel and
// the dialogs. (Until Nov 2026 a lookup was document.querySelector, which a reply's
// <textarea id="input"> answered first: Send sent the reply's words. DA Toolkit's bdbd4ce.)
const FIXED = new Map([...document.querySelectorAll("[id]")].map((el) => [el.id, el]));
function $(sel, root) {
  if (root) return root.querySelector(sel);
  const m = /^#([\w-]+)(?:\s+(\S.*))?$/.exec(sel);
  if (!m) throw new Error(`$(${JSON.stringify(sel)}): a lookup with no element to look in starts from one of the page's own, by id`);
  const el = FIXED.get(m[1]) || null;
  return el && m[2] ? el.querySelector(m[2]) : el;
}

// What the page keeps of a box the user types in or a <details> they open, across a redraw, is
// known by the key it was made with here (h's "data-key"), not by what is written on an element: a
// key only an element the page made has.
const KEYS = new WeakMap();         // element -> its data-key
const keyed = (root, sel) => [...root.querySelectorAll(sel)].filter((el) => KEYS.has(el));

// Text only: an element's HTML is written in one place, rendered(), from md().
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "data-key") { el.setAttribute(k, v); KEYS.set(el, String(v)); }
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else if (v === true) el.setAttribute(k, "");
    else el.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

async function api(method, path, body) {
  let res;
  try {
    res = await fetch(path, {
      method, headers: { "X-Token": TOKEN, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    // no answer at all: said in the user's words, not the browser's ("Failed to fetch") (DA Toolkit's 52455af)
    const err = new Error("DA Vibe Manager didn't answer: the connection to it is lost, so this may not have been done.");
    err.unreachable = true;
    throw err;
  }
  let data = {};
  try { data = await res.json(); } catch { /* empty */ }
  if (!res.ok) {
    const err = new Error(data.error || data.detail || `${res.status} ${res.statusText}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

// `title`: more of what it says, as its tooltip (a partial TEE attestation's: what each shortfall costs), and
// then it stays a while longer to be read
function toast(text, kind = "info", ms = 6000, title = "") {
  const el = h("div", { class: `toast ${kind}`, ...(title ? { title } : {}) }, text);
  if (title) ms = Math.max(ms, 20000);
  $("#toasts").append(el);
  setTimeout(() => el.remove(), ms);
}

// the app window's clipboard goes through GTK (WebKitGTK's own is unreliable there); then the browser's own ways. It
// throws when nothing was copied: until Nov 2026 a failure was swallowed and "Copied." showed all the same, with the
// clipboard still holding what it held before (DA Toolkit's 52455af)
async function clipWrite(text) {
  if (DESKTOP) {
    try { await api("POST", "/api/desktop/clipboard", { text }); return; } catch { /* the browser's own ways, below */ }
  }
  try { await navigator.clipboard.writeText(text); return; } catch { /* not allowed here, or an older browser: the old way */ }
  const had = document.activeElement;
  const ta = h("textarea", { value: text, tabindex: -1, "aria-hidden": "true", style: "position:fixed;left:-9999px;top:0" });
  (MODALS.at(-1)?.box || document.body).append(ta);       // inside an open dialog, which holds the focus
  ta.focus();
  ta.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch { /* not copied */ }
  ta.remove();
  had?.focus?.();
  if (!ok) throw new Error("Nothing was copied: the clipboard couldn't be written to. Select the text and copy it by hand.");
}

async function guarded(fn) {
  try { return await fn(); } catch (e) { toast(e.message, "error"); }
}

// AI output is untrusted (it can be steered by what it reads), and so are an app's notes and
// release notes, which come from elsewhere: it is Markdown, never HTML. Two layers hold it to that,
// each enough alone (DA Toolkit's bdbd4ce, Nov 2026).
//
// The first is the Markdown renderer. HTML written in the text is not read as HTML at all (marked's
// two tokenizers for it are off, and a token of that kind would be written out escaped), so
// "<your-app>" shows as typed and no element comes from the text: only the ones Markdown itself
// stands for. A link is made for an http(s) or mailto address and for nothing else, an image is
// shown as a link to it (nothing is loaded from elsewhere), a task list's box is a character.
// (Until Nov 2026 marked passed HTML through: "<your-app>" vanished, and a reply's
// <textarea id="input"> was an element of the page.)
const escapeHtml = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
  .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
const LINKABLE = /^(?:https?|mailto):/i;
const MARKDOWN = new marked.Marked({
  breaks: true,
  tokenizer: { html() { return undefined; }, tag() { return undefined; } },
  renderer: {
    html(token) { return escapeHtml(token.raw ?? token.text); },
    link(token) {
      const text = this.parser.parseInline(token.tokens);
      if (!LINKABLE.test(String(token.href ?? "").trim())) return text;
      return `<a href="${escapeHtml(token.href)}"${token.title ? ` title="${escapeHtml(token.title)}"` : ""}>${text}</a>`;
    },
    image(token) {
      const text = escapeHtml(token.text || token.href);
      return LINKABLE.test(String(token.href ?? "").trim()) ? `<a href="${escapeHtml(token.href)}">${text}</a>` : text;
    },
    checkbox(token) { return token.checked ? "☑" : "☐"; },
  },
});

// The second is DOMPurify, over what the renderer wrote: the elements and attributes Markdown stands
// for and no others. No id, class or name (the page finds and styles its own by those), no data-*
// (the page's own marks), no form controls or dialogs, nothing that loads a remote resource; links
// are http(s) or mailto and open outside. The lists of what is forbidden stand behind the lists of
// what is allowed, should those ever grow.
const MD_OPTS = {
  ALLOWED_TAGS: ["p", "br", "hr", "strong", "em", "del", "code", "pre", "blockquote", "ul", "ol", "li",
    "h1", "h2", "h3", "h4", "h5", "h6", "table", "thead", "tbody", "tr", "th", "td", "a"],
  ALLOWED_ATTR: ["href", "title", "start", "align"],
  ALLOW_DATA_ATTR: false,
  ALLOW_ARIA_ATTR: false,
  FORBID_TAGS: ["img", "picture", "source", "svg", "math", "video", "audio", "iframe", "object", "embed", "form", "input", "button", "style", "link", "meta", "base",
    "textarea", "select", "option", "optgroup", "datalist", "dialog", "label", "fieldset", "legend", "output", "marquee", "map", "area", "template", "slot"],
  FORBID_ATTR: ["style", "srcset", "poster", "background", "ping", "formaction",
    "id", "class", "name", "for", "form", "hidden", "slot", "is", "tabindex", "contenteditable", "draggable", "popover", "inert", "role"],
  ALLOWED_URI_REGEXP: LINKABLE,
  // with a URI pattern of its own, DOMPurify checks every attribute not marked URI-safe against
  // it: numbered steps split by code blocks would all start at 1, table columns lose alignment
  ADD_URI_SAFE_ATTR: ["start", "align"],
};
DOMPurify.addHook("afterSanitizeAttributes", (node) => {
  if (node.tagName === "A") { node.setAttribute("target", "_blank"); node.setAttribute("rel", "noopener noreferrer"); }
});
const md = (text) => markInsecure(DOMPurify.sanitize(MARKDOWN.parse(String(text || "")), MD_OPTS));

// Text the assistant, a web page or an app's notes wrote, shown as the Markdown it is: the one place
// on the page where HTML is given to an element, and all of it is md()'s. Everything else such text
// reaches is a text node.
function rendered(text, attrs = { class: "md" }, tag = "div") {
  const el = h(tag, attrs);
  el.innerHTML = md(text);
  return el;
}

// ---- a link that isn't secure: marked where it is shown, and asked about before it opens
// (DA Assistant's linkwarning, 214b26c, Nov 2026). Plain http to anywhere but this computer or its network
// (netpolicy.py's rule, which has no .onion) is a page anyone on the way can read, or change before it
// arrives. The mark comes after the link, from the address the link really has, so link text that reads
// https:// over an http:// href is marked all the same; its words are the stylesheet's (::after), so
// copying and Find leave them out.
const INSECURE_CLASS = "insecure-link";
const INSECURE_WORDS = "⚠ not secure";
const INSECURE_TIP = "Not secure: this address uses plain http, so the page isn't encrypted. Anyone between you and the site can read it, or change it on its way.";
// what a browser takes off both ends of an address, and out of it anywhere (WHATWG URL parsing)
const LINK_ENDS = /^[\u0000-\u0020]+|[\u0000-\u0020]+$/g;
const LINK_BREAKS = /[\t\n\r]/g;
const LINK_UNSAFE = /[\\\s\u0000-\u001f\u007f]/;

// netpolicy.is_local_host, for a host as a browser reads it: localhost, *.localhost, *.local, loopback,
// the private ranges, link-local and unique local addresses
function isLocalHost(host) {
  host = String(host || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!host) return false;
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) return true;
  const v4 = (text) => {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
    if (!m) return null;
    const b = m.slice(1).map(Number);
    return b.every((x) => x <= 255) ? b : null;
  };
  const local4 = (b) => b[0] === 127 || b[0] === 10 || (b[0] === 172 && b[1] >= 16 && b[1] <= 31)
    || (b[0] === 192 && b[1] === 168) || (b[0] === 169 && b[1] === 254);
  const four = v4(host);
  if (four) return local4(four);
  if (!host.includes(":")) return false;
  // IPv6, as the browser writes it (compressed): expanded to its eight groups
  let text = host, tail = [];
  const embedded = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  if (embedded) {                                       // a dotted IPv4 address in its last 32 bits
    const b = v4(embedded[2]);
    if (!b) return false;
    tail = [(b[0] << 8) | b[1], (b[2] << 8) | b[3]];
    text = embedded[1].endsWith("::") ? embedded[1] : embedded[1].slice(0, -1);
  }
  const halves = text.split("::");
  if (halves.length > 2) return false;
  const part = (x) => (x ? x.split(":").map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN)) : []);
  const head = part(halves[0]), rest = halves.length === 2 ? part(halves[1]) : [];
  const fill = 8 - tail.length - head.length - rest.length;
  if (halves.length === 2 ? fill < 1 : fill !== 0) return false;
  const groups = [...head, ...Array(halves.length === 2 ? fill : 0).fill(0), ...rest, ...tail];
  if (groups.some((g) => !(g >= 0 && g <= 0xffff))) return false;
  if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff)      // IPv4-mapped
    return local4([groups[6] >> 8, groups[6] & 255, groups[7] >> 8, groups[7] & 255]);
  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return true;   // ::1
  return (groups[0] & 0xfe00) === 0xfc00 || (groups[0] & 0xffc0) === 0xfe80;      // fc00::/7, fe80::/10
}

// Whether a link to `href` would be opened over plain http somewhere other than this computer or its
// network. https, mailto: and every other scheme are not. A host that can't be judged as written (a
// backslash or a space in the address, one a browser can't read) is taken for one elsewhere.
function insecureLink(href) {
  const text = String(href ?? "").replace(LINK_ENDS, "");
  if (!text.replace(LINK_BREAKS, "").toLowerCase().startsWith("http:")) return false;
  if (LINK_UNSAFE.test(text)) return true;
  let host;
  try { host = new URL(text).hostname; } catch { return true; }
  return !isLocalHost(host);
}

// Sanitized HTML with the mark after every link that isn't secure, and that link's title the warning's.
function markInsecure(html) {
  const t = document.createElement("template");
  t.innerHTML = html;
  for (const a of t.content.querySelectorAll("a[href]")) {
    if (!insecureLink(a.getAttribute("href"))) continue;
    a.setAttribute("title", INSECURE_TIP);
    const mark = document.createElement("span");
    mark.className = INSECURE_CLASS;
    mark.setAttribute("title", INSECURE_TIP);
    mark.setAttribute("role", "note");
    mark.setAttribute("aria-label", INSECURE_WORDS);
    a.after(mark);
  }
  return t.innerHTML;
}

// Opening one asks first, naming the whole address; Cancel is the default (and Escape's answer).
const confirmedLinks = new WeakSet();
function guardInsecureLinks() {
  const ask = (e) => {
    if (e.type === "auxclick" && e.button !== 1) return;
    const a = e.target.closest?.("a[href]");
    if (!a || confirmedLinks.has(a) || !insecureLink(a.href)) return;
    e.preventDefault();
    e.stopPropagation();
    const url = a.href;
    const m = modal({ title: "Open a link that isn't secure?", body: h("div", {},
      h("p", { class: "small" }, "This page isn't encrypted: anyone between you and the site can read it, or change it on its way."),
      h("pre", { class: "small mono" }, url)),
    buttons: [{ label: "Cancel" }, { label: "Open anyway", kind: "danger", onClick: () => {
      const open = h("a", { href: url, target: "_blank", rel: "noopener noreferrer" });
      confirmedLinks.add(open);
      document.body.append(open);
      open.click();
      open.remove();
    } }] });
    m.box.querySelector(".buttons button")?.focus();          // Cancel: what Enter does unless the user moves
  };
  document.addEventListener("click", ask, true);
  document.addEventListener("auxclick", ask, true);
}

function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}
const fmtDay = (ts) => new Date(ts * 1000).toLocaleDateString([], { day: "numeric", month: "short" });
const fmtTime = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

// Images are fetched with the token and shown from blob URLs (the page loads nothing else).
function authImg(url, cls = "") {
  const img = h("img", { class: cls, alt: "" });
  if (S.imgs.has(url)) img.src = S.imgs.get(url);
  else fetch(url, { headers: { "X-Token": TOKEN } }).then((r) => (r.ok ? r.blob() : null)).then((b) => {
    if (!b) return;
    const src = URL.createObjectURL(b);
    S.imgs.set(url, src);
    img.src = src;
  }).catch(() => {});
  img.addEventListener("click", () => modal({ title: "", body: h("img", { class: "full", src: img.src }), buttons: [{ label: "Close" }] }));
  return img;
}

// Dialogs stack, the newest on top (DA Toolkit's 5334904). The top one is a dialog to a screen reader (role,
// aria-modal, its title as its name) and holds the keyboard: Tab goes round inside it, focus that lands elsewhere
// comes back, Escape reaches it wherever the focus is, and when it closes the focus returns to what had it before (the
// button that opened it, or the dialog under it). A dialog takes the focus itself as it opens: its first field, or,
// with none, the dialog (never its OK button: Enter must not confirm a removal).
// guard: the dialog is a form. Once something in it was typed or changed (but for fields marked data-no-guard),
// Escape and a click outside it ask before closing, since that would discard it; its own buttons close as before.
// (Until Nov 2026 a dialog took no focus: it stayed on the button that opened it, so Enter opened the same dialog
// again over it, three "Remove this provider?" for two presses, each removing it once more; Tab walked into the page
// behind; and a click on the backdrop closed a half-filled provider form unasked.)
const MODALS = [];              // the open dialogs, the top one last

function focusables(box) {
  return [...box.querySelectorAll("a[href], button, input, select, textarea, summary, [tabindex]")].filter((el) =>
    !el.disabled && el.getAttribute("tabindex") !== "-1" && el.type !== "hidden" && !el.closest(".hidden") && el.offsetParent !== null);
}

function dialogKeys(e) {
  const top = MODALS.at(-1);
  if (!top) return;
  if (e.key === "Escape") {
    e.preventDefault();
    top.dismiss();
  } else if (e.key === "Tab") {
    const all = focusables(top.box), at = document.activeElement;
    const to = !all.length ? top.box : !top.box.contains(at) ? (e.shiftKey ? all.at(-1) : all[0])
      : e.shiftKey && (at === all[0] || at === top.box) ? all.at(-1) : !e.shiftKey && at === all.at(-1) ? all[0] : null;
    if (to) { e.preventDefault(); to.focus(); }
  }
}
document.addEventListener("keydown", dialogKeys, true);
document.addEventListener("focusin", (e) => {
  const top = MODALS.at(-1);
  if (top && e.target instanceof Element && !top.box.contains(e.target) && !$("#toasts").contains(e.target)) top.box.focus();
});

function modal({ title, body, buttons = [], onClose, guard = false }) {
  const opener = document.activeElement;
  const box = h("div", { class: "modal", tabindex: -1, role: "dialog", "aria-modal": "true", "aria-label": title || null });
  const overlay = h("div", { class: "overlay" }, box);
  const m = { box, edited: false, closed: false, asking: false };
  const close = () => {
    if (m.closed) return;
    m.closed = true;
    overlay.remove();
    MODALS.splice(MODALS.indexOf(m), 1);
    const back = opener?.isConnected && opener !== document.body ? opener : MODALS.at(-1)?.box;
    back?.focus?.();
    onClose?.();
  };
  const mayDiscard = async () => {
    if (!guard || !m.edited) return true;
    if (m.asking) return false;
    m.asking = true;
    try {
      return await confirmModal("Close without saving?", "What you typed or changed here hasn't been saved. Closing discards it.", "Discard it", "danger");
    } finally {
      m.asking = false;
    }
  };
  m.dismiss = async () => { if (await mayDiscard()) close(); };
  if (guard) {
    const edit = (e) => { if (!e.target.closest?.("[data-no-guard]")) m.edited = true; };
    box.addEventListener("input", edit);
    box.addEventListener("change", edit);
  }
  if (title) box.append(h("h2", {}, title));
  box.append(h("div", { class: "content" }, body));
  const bar = h("div", { class: "buttons" });
  for (const b of buttons) {
    const btn = h("button", { class: b.kind || "", type: "button" }, b.label);
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try { if ((await b.onClick?.()) !== true) close(); } catch (e) { toast(e.message, "error"); } finally { btn.disabled = false; }
    });
    bar.append(btn);
  }
  if (buttons.length) box.append(bar);
  overlay.addEventListener("mousedown", (e) => { if (e.target === overlay) m.dismiss(); });
  overlay._close = close;                       // closed by what opens another in its place (pickProviderModel)
  MODALS.push(m);
  $("#modal-root").append(overlay);
  setTimeout(() => {
    if (m.closed || MODALS.at(-1) !== m || box.contains(document.activeElement)) return;
    (box.querySelector("input:not([type=checkbox]):not([type=radio]):not([type=file]), textarea, select") || box).focus();
  }, 30);
  return { close, box, saved: () => { m.edited = false; } };
}

function confirmModal(title, message, okLabel = "OK", kind = "primary") {
  return new Promise((resolve) => {
    let ok = false;
    modal({ title, body: h("div", {}, message), buttons: [{ label: "Cancel" }, { label: okLabel, kind, onClick: () => { ok = true; } }],
      onClose: () => resolve(ok) });
  });
}

// ------------------------------------------------------------------ events

// The events socket. While it is down a banner says so; before each new try the token is tried on a small request,
// so a server that isn't running (yet) is tried again, and a token it refuses (it was started again) ends with a
// message in place of the page, as an address with no token does at once. (Until Nov 2026 the page stayed "Starting…"
// for ever with a token missing or refused, and looked the same connected or not: DA Toolkit's 52455af.)
const NO_TOKEN = "This address carries no access token, so DA Vibe Manager can't be used from it. Open DA Vibe Manager from its menu entry, or with the whole address it prints when it starts.";
const TOKEN_REFUSED = "DA Vibe Manager refused this page's access token: it has been started again since the page was opened, and every start has a token of its own. Close this tab and open DA Vibe Manager again.";

function connect() {
  const ws = new WebSocket(`ws://${location.host}/ws/events?t=${encodeURIComponent(TOKEN)}`);
  ws.onopen = () => connectionLost(false);
  ws.onmessage = (m) => { connectionLost(false); handle(JSON.parse(m.data)); };
  ws.onclose = () => {
    if (S.ended) return;
    connectionLost(true);
    setTimeout(reconnect, 1500);
  };
}

async function reconnect() {
  if (S.ended) return;
  try {
    await api("GET", "/api/state");
  } catch (e) {
    if (e.status === 403) return noAccess(TOKEN_REFUSED);
    if (e.unreachable) return setTimeout(reconnect, 1500);    // not running, or not yet: keep trying
  }
  connect();
}

function connectionLost(lost) {
  const banner = $("#conn-banner");
  banner.textContent = lost ? "⚠ The connection to DA Vibe Manager is lost; reconnecting… What is shown here may be out of date, and nothing can be sent until it is back." : "";
  banner.classList.toggle("hidden", !lost);
}

// The page can't be used: said in place of the page, where an empty shell would say nothing.
function noAccess(why) {
  S.ended = true;
  document.body.replaceChildren(h("div", { class: "quit-note", role: "alert" }, h("h2", {}, "DA Vibe Manager isn't open in this page."), h("p", {}, why)));
}

function handle(ev) {
  const st = S.state;
  switch (ev.type) {
    case "state": {
      // a new chat (or the first state) scrolls to its end; anything else leaves the user where they read
      const fresh = !st || st.conversation?.id !== ev.state.conversation?.id;
      if (fresh && S.files.length) { S.files = []; renderFiles(); }
      S.state = ev.state;
      S.live = ev.state.live;
      S.activity = ev.state.activity;
      render(fresh);
      break;
    }
    case "chat":
      st.chat.push(ev.entry);
      renderChat(true);
      break;
    case "turn_start":
      st.busy = true; S.live = ev.entry; S.liveText = ""; S.thinking = true;
      renderChat(true); renderStatus();
      break;
    case "entry":
      S.live = ev.entry;
      if (!ev.interjected) { S.liveText = ""; S.thinking = false; S.thinkingFor = 0; }
      scheduleRender();
      break;
    case "thinking":
      S.thinkingFor = ev.seconds; S.thinkingWords = Math.round((ev.reasoning_chars || 0) / 6); S.thinking = true;
      scheduleRender();
      break;
    case "delta":
      if (ev.kind === "text") { S.liveText += ev.text; S.thinking = false; } else S.thinking = true;
      scheduleRender();
      break;
    case "activity": {
      // every few seconds while it works: updated in place, so the chat isn't redrawn under the user
      S.activity = ev.activity;
      const old = S.activityEl?.isConnected ? S.activityEl : null;
      const now = S.activity ? activityEl(S.activity, S.live || {}) : null;
      if (old && now) old.replaceWith(now);
      else if (old || now) scheduleRender();
      renderStatus();
      break;
    }
    case "turn_end":
      st.busy = false; S.live = null; S.liveText = ""; st.chat = ev.chat;
      renderChat(true); renderStatus();
      break;
    case "request":
      st.requests[ev.request.id] = ev.request;
      scheduleRender(); renderStatus();
      break;
    case "question":
      st.questions[ev.question.id] = ev.question;
      scheduleRender(); renderStatus();
      break;
    case "workspace": {
      const was = st.workspace || {};
      st.workspace = ev.workspace;
      renderStatus();
      // trouble while the sandbox is prepared shows in the chat as it happens (sandboxBox)
      if ((was.trouble || "") !== (ev.workspace.trouble || "") || was.state !== ev.workspace.state) renderChat();
      if (S.panel === "activity") openPanel("activity");
      break;
    }
    case "backups":
      st.backups = ev.backups;
      if (S.panel === "settings" && !typingInPanel()) openPanel("settings");
      break;
    case "sync":
      st.sync = ev.sync;
      // only its own section drawn again: the rest of Settings stays put (and isn't fetched again)
      if (S.panel === "settings" && !typingInPanel()) {
        const old = $("#panel-body [data-section=sync]");
        if (old) old.replaceWith(syncSettings()); else openPanel("settings");
      }
      break;
    case "apps":
      st.apps = ev.apps;
      renderAppsCount();
      if (S.panel === "apps") openPanel("apps");
      break;
    case "deliveries":
      st.deliveries = ev.deliveries;
      scheduleRender();
      renderAppsCount();
      if (S.panel === "apps") openPanel("apps");
      break;
    case "network":
      if (ev.event.kind === "tee_reply") {
        markChecked(st.network, ev.event);
      } else {
        st.network.push(ev.event);
        if (st.network.length > 300) st.network.shift();
      }
      if (S.panel === "activity") openPanel("activity");
      break;
    case "spend":
      st.spend = ev.spend;
      renderStatus();
      break;
    case "toast":
      toast(ev.text, ev.level || "info", 9000, ev.detail || "");
      break;
  }
}

let pending = false;
function scheduleRender() {
  if (pending) return;
  pending = true;
  requestAnimationFrame(() => { pending = false; renderChat(false); });
}

// ------------------------------------------------------------------ top bar & status

function waitingOnUser() {
  const st = S.state;
  return Object.values(st.requests).some((r) => ["pending", "done"].includes(r.status))
    || Object.values(st.questions).some((q) => q.status === "pending");
}

// why the assistant can't start: the keyring isn't open yet, the key stored is held back (Engine.assistant_status:
// entered for another address, or plain http to another machine), or nothing is set up
// (or the assistant's provider has a key, but something else of it isn't right: "problem", its words shown, never the
// first run's NanoGPT screen)
function notReadyAs(st) {
  if (st.keyring_wait) return "keyring";
  if (st.assistant?.key_held) return "held";
  const asst = (st.config?.providers || []).find((p) => p.name === st.config.settings?.builder_provider);
  return asst?.has_key && st.assistant?.error ? "problem" : "setup";
}

const NOT_READY_WORDS = { keyring: "Waiting for your keyring", held: "Your API key isn't sent", problem: "Needs a look in Settings", setup: "Needs setting up" };

function renderStatus() {
  const st = S.state;
  const el = $("#status"), text = $("#status-text");
  const w = st.workspace || {};
  let cls = "ok", msg = "Ready";
  if (!st.ready) { cls = "wait"; msg = NOT_READY_WORDS[notReadyAs(st)]; }
  else if (w.state === "needs_podman") { cls = "wait"; msg = "Install Podman first"; }
  else if (w.state === "failed") { cls = "bad"; msg = "The sandbox couldn't start"; }
  else if (w.state === "removed") { cls = ""; msg = "The sandbox is removed"; }
  else if (waitingOnUser()) { cls = "wait"; msg = "Waiting for you"; }
  else if (st.busy) { cls = "busy"; msg = "Working…"; }
  else if (S.activity?.tasks?.length) { cls = "busy"; msg = "Ready to talk · still working in its sandbox"; }
  else if (w.state === "building" && w.trouble) { cls = "wait"; msg = "Preparing its sandbox: download trouble, still trying…"; }
  else if (w.state === "building") { cls = "busy"; msg = "Preparing its sandbox (first time: a few minutes)…"; }
  else if (w.state === "starting") { cls = "busy"; msg = "Starting its sandbox…"; }
  else if (w.state !== "running") { cls = ""; msg = "Sandbox stopped"; }
  el.className = `status ${cls}`;
  const [cost, costWhy] = spendText(st.spend);
  text.textContent = msg + cost;
  el.title = [notReadyAs(st) === "held" ? st.assistant.error
    : w.state === "failed" ? w.summary || w.error : [w.trouble, w.step].filter(Boolean).join("\n"), costWhy].filter(Boolean).join("\n\n");
  $("#stop-btn").classList.toggle("hidden", !st.busy);
  $("#send-btn").classList.toggle("hidden", st.busy && !$("#input").value.trim() && !S.files.length);
  $("#input").placeholder = !st.ready ? (notReadyAs(st) === "held" ? "Your API key isn't sent: see above…" : "Set up first…")
    : waitingOnUser() ? "Reply, or decide on the card above…"
    : st.busy ? "Write any time: it reads it with its next step…"
    : w.state === "needs_podman" ? "Install Podman first (above)…"
    : w.state === "removed" ? "Write to make the sandbox again (a few minutes)…"
    : ["building", "starting"].includes(w.state) ? "Type away: it's sent as soon as the sandbox is ready…"
    : modePlaceholder();
}

// what the box to write in asks for, in this kind of chat
function modePlaceholder() {
  const c = S.state.conversation || {};
  return c.mode === "app" && c.remake ? "Anything to tell me before I start? Or “go ahead”."
    : c.mode === "app" ? `What should ${chatAppName(c)} do better?`
    : c.mode === "computer" ? (c.app ? `What goes wrong with ${chatAppName(c)}?` : "What's wrong?") : "Pick one above, or just ask…";
}

// this chat's cost: the tokens the app counted, at the provider's listed prices (Engine.spend)
function spendText(sp) {
  if (!sp || !sp.tokens) return ["", ""];
  const usd = (n) => (n < 0.01 ? "under $0.01" : `about $${n.toFixed(2)}`);
  const why = [`This chat so far: ${sp.tokens.toLocaleString()} tokens. The cost is an estimate, at the provider's listed prices.`];
  if (sp.included >= 0.005) why.push(`Models a NanoGPT subscription includes count as $0 here; without a subscription they'd cost ${usd(sp.included)}.`);
  if (sp.unpriced.length) why.push(`No prices are known for ${sp.unpriced.join(", ")}, so they aren't counted.`);
  return [sp.paid >= 0.01 ? ` · this chat ${usd(sp.paid)}` : "", why.join("\n")];
}

function renderAppsCount() {
  const list = S.state.apps || [];
  const news = list.filter((a) => a.latest?.status === "new" || (a.update?.status === "available" && a.watch !== false && a.skip !== a.update.latest)).length;
  $("#apps-count").textContent = list.length ? (news ? `${news} new` : String(list.length)) : "";
}

function render(scroll = true) {
  const st = S.state;
  applyTheme(st.config.settings.theme);
  $("#banner").textContent = st.keyring_error ? `⚠ ${st.keyring_error}` : st.ui_notice || "";
  $("#banner").classList.toggle("hidden", !st.keyring_error && !st.ui_notice);
  renderStatus();
  renderAppsCount();
  renderMode();
  renderChat(scroll);
  // a settings field the user is writing in isn't redrawn under them (the panel catches up afterwards)
  if (S.panel && !(S.panel === "settings" && typingInPanel())) openPanel(S.panel);
}

// whether the user is writing in a field of the open panel (a redraw would wipe it)
function typingInPanel() {
  const a = document.activeElement;
  return !!a?.closest?.("#panel") && (a.tagName === "TEXTAREA"
    || (a.tagName === "INPUT" && !["checkbox", "radio", "file", "submit", "button"].includes(a.type)));
}

// a redraw keeps the <details> the user has opened (those with a data-key) open
function keepOpen(root, redraw) {
  const open = new Set(keyed(root, "details[open]").map((d) => KEYS.get(d)));
  redraw();
  if (open.size) for (const d of keyed(root, "details")) if (open.has(KEYS.get(d))) d.open = true;
}

// ------------------------------------------------------------------ chat

const nearBottom = (el) => el.scrollHeight - el.scrollTop - el.clientHeight < 120;

// a re-render would drop what the user has selected to copy: it waits until the selection goes
const selectingInChat = () => {
  const sel = window.getSelection();
  return sel && !sel.isCollapsed && sel.rangeCount && $("#chat").contains(sel.getRangeAt(0).commonAncestorContainer);
};
document.addEventListener("selectionchange", () => {
  if (S.chatHeld && !selectingInChat()) { const scroll = S.chatHeld === "scroll"; S.chatHeld = null; renderChat(scroll); }
});

function renderChat(scroll) {
  const box = $("#chat");
  if (S.state.ready && selectingInChat()) { S.chatHeld = scroll || S.chatHeld === "scroll" ? "scroll" : "held"; return; }
  const stick = scroll || nearBottom(box);
  const st = S.state;
  // a re-render must not lose what the user is typing into a card
  const focus = document.activeElement;
  const keep = focus && box.contains(focus) && KEYS.has(focus) ? { key: KEYS.get(focus), value: focus.value, pos: focus.selectionStart } : null;
  const typed = {};
  for (const el of keyed(box, "input, textarea")) typed[KEYS.get(el)] = el.value;
  if (!st.ready) {
    box.replaceChildren({ keyring: keyringScreen, held: heldKeyScreen, problem: problemScreen, setup: setupScreen }[notReadyAs(st)]());
    $("#composer").classList.add("hidden");
    return;
  }
  $("#composer").classList.remove("hidden");
  const items = st.chat.map((e, i) => entryEl(e, false, i));
  if (S.live) items.push(entryEl(S.live, true, "live"));
  // its turn has ended, but what it started (a build) goes on: the user can talk with it meanwhile. Only then: the
  // last look at the sandbox outlives the turn by up to one look (Engine._watch_loop), and until Nov 2026 every
  // turn's end showed "Still running in its sandbox" for those seconds, with nothing running
  else if (S.activity?.tasks?.length || S.activity?.check) items.push(h("div", { class: "msg assistant" }, h("div", { class: "muted small" },
    "Still running in its sandbox. You can keep talking: it's told when this finishes."), activityEl(S.activity, {})));
  const trouble = sandboxBox(st.workspace || {});
  keepOpen(box, () => box.replaceChildren(...(st.podman ? [podmanBox(st.podman)] : []), ...(trouble ? [trouble] : []),
    ...(items.length ? items : [welcome()])));
  for (const el of keyed(box, "input, textarea")) if (KEYS.get(el) in typed) el.value = typed[KEYS.get(el)];
  if (keep) {
    const el = keyed(box, "input, textarea").find((x) => KEYS.get(x) === keep.key);
    if (el) { el.value = keep.value; el.focus(); try { el.selectionStart = el.selectionEnd = keep.pos; } catch { /* not text */ } }
  }
  if (stick) box.scrollTop = box.scrollHeight;
}

// ------------------------------------------------------------------ the two kinds of chat, never mixed

const shortSource = (url) => (url || "").replace(/^https:\/\//, "").replace(/\.git$/, "");
// where an app's code comes from, as people know it: "GitHub", "GitLab"… and the project's path
function forgeOf(url) {
  let host = "";
  try { host = new URL(url).hostname.toLowerCase(); } catch { return ""; }
  if (host === "github.com") return "GitHub";
  if (host === "codeberg.org") return "Codeberg";
  if (host === "git.sr.ht") return "SourceHut";
  if (host === "bitbucket.org") return "Bitbucket";
  if (host.startsWith("gitlab.") || ["invent.kde.org", "salsa.debian.org", "gitlab.freedesktop.org", "gitlab.gnome.org"].includes(host)) return "GitLab";
  return host;
}
const sourceText = (url) => [forgeOf(url), shortSource(url)].filter(Boolean).join(" · ");
const chatApp = (c) => (S.state.apps || []).find((a) => a.id === c?.app) || null;
const chatAppName = (c) => chatApp(c)?.name || c?.app_name || "";

async function startChat(body, wish = "") {
  await api("POST", "/api/chats/new", body);
  closePanel();
  if (wish) { $("#input").value = wish; autosize(); }
  $("#input").focus();
}

// which app an app chat is about: one of theirs, or one they name
function pickApp() {
  const list = [...(S.state.apps || [])].reverse();
  const name = h("input", { type: "text", maxlength: "80", required: true, placeholder: "Its name, e.g. gThumb or mpv" });
  let m = null;
  const go = (body) => guarded(async () => { await startChat(body); m.close(); });
  const body = h("div", { class: "pick-app" },
    list.length ? h("div", { class: "small muted" }, "One of your apps:") : null,
    list.map((a) => h("button", { type: "button", class: "app-choice", onclick: () => go({ mode: "app", app: a.id }) },
      h("div", { class: "name" }, a.name),
      h("div", { class: "small muted" }, [a.installed?.version || a.base_ref, shortSource(a.upstream)].filter(Boolean).join(" · ")))),
    h("div", { class: "small muted" }, list.length ? "Or another app you use:" : "Which app do you use that you'd like changed?"),
    h("form", { class: "row", onsubmit: (e) => { e.preventDefault(); if (name.value.trim()) go({ mode: "app", app_name: name.value.trim() }); } },
      name, h("button", { type: "submit", class: "primary" }, "Start")));
  m = modal({ title: "Which app?", body, buttons: [{ label: "Cancel" }] });
  if (!list.length) setTimeout(() => name.focus(), 0);
}

function welcome() {
  const c = S.state.conversation || {};
  const ask = (t) => h("button", { type: "button", onclick: () => { $("#input").value = t; $("#input").focus(); autosize(); } }, t);
  const safe = h("div", { class: "small" }, "I can't see your files or change anything by myself. Whenever I need to look at something or change it, I'll ask you first. To show me a file or a picture, attach it with 📎.");
  if (c.mode === "computer" && c.app) {
    const name = chatAppName(c);
    return h("div", { class: "welcome" },
      h("div", {}, `What goes wrong with ${name} on this computer? Tell me what you see.`),
      h("div", { class: "small" }, `I'll look into it on your computer, asking you before every step, and then hand what I find to ${name}'s own chat, so its build gets fixed to work here too.`),
      h("div", { class: "tips" }, ask(`${name} doesn't start.`), ask(`${name} crashes when I `), ask(`${name} looks wrong: `)),
      safe);
  }
  if (c.mode === "computer") {
    return h("div", { class: "welcome" },
      h("div", {}, "Tell me what's wrong: an app that doesn't start or misbehaves, or anything else on your computer."),
      h("div", { class: "tips" },
        ask("An app doesn't start: "),
        ask("My Wi-Fi keeps dropping. Can you find out why?"),
        ask("How do I make the text on my screen bigger?")),
      safe);
  }
  if (c.mode === "app") {
    const a = chatApp(c), name = chatAppName(c);
    if (c.remake) {
      return h("div", { class: "welcome" },
        h("div", {}, `I'll make ${name} again from its official source, with each of your changes made afresh on it.`),
        h("div", { class: "small" }, "Tell me anything that helps: where a change of yours came from (a fork of your own, a commit), anything to add or leave out, or just say “go ahead”."),
        h("div", { class: "tips" }, ask("Go ahead, with all my changes."), ask("My fix is in my fork: …")), safe);
    }
    return h("div", { class: "welcome" },
      h("div", {}, `What should ${name} do better? Tell me the feature you wish it had, or what's wrong with it.`),
      a ? h("div", { class: "small" }, a.changes?.length
        ? `Your ${a.name} has your change${a.changes.length > 1 ? "s" : ""}: ${a.changes.map((x) => x.title).join(" · ")}. A new one goes on top, and it's all kept up to date with ${a.name}'s official releases.`
        : `A change goes on your ${a.name}, and it's kept up to date with ${a.name}'s official releases.`)
        : h("div", { class: "small" }, `If ${name} is open source, I can build you a version with the change, and keep it up to date with its official releases.`),
      h("div", { class: "tips" },
        ask(`I wish ${name} could…`),
        ask(`Something in ${name} doesn't work: …`)),
      safe);
  }
  return h("div", { class: "welcome choose" },
    h("div", {}, "What would you like help with?"),
    h("button", { type: "button", class: "kind", onclick: pickTrouble },
      h("div", { class: "big" }, "🩺 Get an app working on this computer"),
      h("div", { class: "small muted" }, "An app I built doesn't start or misbehaves here? I'll find out why, asking before every step, and get its build fixed. Other problems with your computer too.")),
    h("button", { type: "button", class: "kind", onclick: pickApp },
      h("div", { class: "big" }, "📦 Help me fix or add a feature to an app"),
      h("div", { class: "small muted" }, "Name an app you use and say how it should be better. I build you a version that does it, and keep it up to date.")),
    safe);
}

// what kind of chat this is, under the app's name, and what the box to write in asks for
function renderMode() {
  const c = S.state.conversation || {};
  const el = $("#mode");
  const kind = c.mode === "computer" ? (c.app ? `🩺 Getting ${chatAppName(c)} working here` : "🩺 Your computer") : c.mode === "app" ? (c.remake ? `📦 ${chatAppName(c)}, made again cleanly` : `📦 Improving ${chatAppName(c)}`) : "";
  // sealed end to end: a chat that ran on a sealed model (NanoGPT's private/, Tinfoil's, a Chutes -TEE one), or one the
  // sealed model it has now will seal; its level, and what it means, in the tooltip (llm/privacy.py)
  const now = S.state.assistant?.privacy;
  const sealed = c.sealed || c.privacy?.kind === "sealed" || now?.kind === "sealed" || /^\s*private\//i.test(S.state.config?.settings?.builder_model || "");
  const partial = sealed && (now?.kind === "sealed" ? now.level === "partial" : c.privacy?.service === "chutes");
  // the assistant's sealed enclave as last attested (Models.attested): the suite its requests go with, and the summary
  const att = now?.kind === "sealed" ? S.state.assistant?.attested : null;
  const text = kind && sealed ? `${kind} · 🔒 Private${partial ? " (partial)" : ""}${att?.sealing ? ` · ${suiteWords(att.sealing)}` : ""}` : kind;
  el.textContent = text;
  el.title = sealed ? [now?.kind === "sealed" && now.note ? now.note : "Sealed end to end: only the attested enclave can read this chat",
    att?.summary].filter(Boolean).join("\n\n") : "";
  el.classList.toggle("hidden", !text);
}

// in a chat about the computer: what needs a change to an app is for an app chat, on the user's click
function suggestCard(p) {
  return h("div", { class: "card suggest" },
    h("div", {}, `💡 That needs a change to ${p.app} itself. An app chat can build you a version of ${p.app} with it, and keep it up to date.`),
    h("div", { class: "small muted" }, `“${p.wish}”`),
    h("div", { class: "actions" }, h("button", { class: "small primary", onclick: () => guarded(() =>
      startChat(p.app_id ? { mode: "app", app: p.app_id } : { mode: "app", app_name: p.app }, p.wish)) }, `Start an app chat about ${p.app}`)));
}

// what a chat about getting an app working here found: the user reads it (and can change it), and
// with a click starts the app's own chat with it, where its build is fixed
function findingsCard(p) {
  const text = h("textarea", { class: "cmd", rows: 6, "data-key": `findings-${p.app_id || p.app}` }, p.findings);
  text.value = p.findings;
  return h("div", { class: "card findings" },
    h("div", {}, h("b", {}, `🩺 What I found about ${p.app}`)),
    h("div", { class: "small muted" }, `For ${p.app}'s own chat, where its build is fixed so it works here and still works where it did. You can change it first; it's sent only when you send it there.`),
    text,
    h("div", { class: "actions" }, h("button", { class: "small primary", onclick: () => guarded(() => startChat(
      p.app_id ? { mode: "app", app: p.app_id } : { mode: "app", app_name: p.app },
      `I looked into why ${p.app} doesn't work properly on this computer. What we found:\n\n${text.value.trim()}\n\nPlease fix the build so it works here, and still works where it did.`)) },
      `Fix ${p.app}'s build with this`)));
}

// which app isn't working here: one of theirs, or something else on the computer
function pickTrouble() {
  const list = [...(S.state.apps || [])].reverse().sort((a, b) => !!b.installed - !!a.installed);
  let m = null;
  const go = (body) => guarded(async () => { await startChat(body); m.close(); });
  const body = h("div", { class: "pick-app" },
    list.length ? h("div", { class: "small muted" }, "Which of your apps?") : null,
    list.map((a) => h("button", { type: "button", class: "app-choice", onclick: () => go({ mode: "computer", app: a.id }) },
      h("div", {}, a.name), h("div", { class: "small muted" }, a.installed ? `${a.installed.version}, installed` : "not installed yet"))),
    h("button", { type: "button", class: "app-choice", onclick: () => go({ mode: "computer" }) },
      h("div", {}, "Something else on my computer"), h("div", { class: "small muted" }, "Another app, a setting, Wi-Fi, sound…")));
  m = modal({ title: "What isn't working?", body, buttons: [{ label: "Cancel" }] });
}

function entryEl(e, live, idx = "") {
  if (e.kind === "note") return h("div", { class: "msg note" }, e.text,
    e.retry === "workspace" && S.state.workspace?.state === "failed"
      ? h("div", {}, h("button", { class: "small", onclick: () => guarded(() => api("POST", "/api/workspace/start")) }, "Try again")) : null);
  if (e.kind === "user") {
    const msg = h("div", { class: `msg user${e.queued ? " queued" : ""}`, title: e.queued ? "Sent when the assistant is ready" : "" },
      e.text || null, filesEl(e.files));
    if (!e.shared) return msg;
    return h("div", { class: "user-wrap" }, msg, h("details", { class: "shared small muted", "data-key": `shared-${idx}` },
      h("summary", {}, "Sent with it: about this computer (Settings)"), h("pre", {}, e.shared)));
  }
  // what the user wrote while it worked splits the entry where they wrote it
  const out = [];
  let box = h("div", { class: "msg assistant" });
  // a turn that failed: Claude Code says why in the reply and as the turn's error, the same words (bridge.py
  // api_error_words), shown once, as the error (until Nov 2026 they were shown twice, the reply with a Copy button)
  const failed = e.error && e.error !== "stopped" ? String(e.error).trim() : "";
  const parts = (e.parts || []).filter((p) => !(failed && p.t === "text" && String(p.text).trim() === failed));
  const said = parts.filter((p) => p.t === "text").map((p) => p.text).join("\n\n");
  if (e.woken) box.append(h("div", { class: "muted small" }, "Something it left running has finished:"));
  parts.forEach((p, i) => {
    const last = i === parts.length - 1;
    if (p.t === "user") {
      if (box.childNodes.length) out.push(box);
      out.push(h("div", { class: "msg user" }, p.text || null, filesEl(p.files)));
      box = h("div", { class: "msg assistant" });
    }
    else if (p.t === "text") box.append(rendered(p.text, { class: "md" }));
    // the model's thinking, shown as it goes (faint): Claude Code asks Opus to write it as progress
    // updates for the reader, and folded away it hid what Opus had to say
    else if (p.t === "thinking") box.append(rendered(p.text, { class: "reasoning md", title: "Its thinking" }));
    else if (p.t === "steps") box.append(stepsEl(p.items, live && last, `steps-${idx}-${i}`));
    else if (p.t === "request") { const r = S.state.requests[p.id]; if (r) box.append(requestCard(r)); }
    else if (p.t === "question") { const q = S.state.questions[p.id]; if (q) box.append(questionCard(q)); }
    else if (p.t === "screenshot") box.append(h("div", { class: "shot" }, authImg(`/api/screens/${encodeURIComponent(p.file)}`), p.caption ? h("div", { class: "small muted" }, p.caption) : null));
    else if (p.t === "delivery") { const d = (S.state.deliveries || []).find((x) => x.id === p.id); if (d) box.append(deliveryCard(d)); }
    else if (p.t === "suggest") box.append(suggestCard(p));
    else if (p.t === "findings") box.append(findingsCard(p));
  });
  if (live && S.activity) box.append(activityEl(S.activity, e));
  if (live && e.retry) {
    const why = e.retry.reason || (e.retry.status ? `error ${e.retry.status}` : "no answer");
    box.append(h("div", { class: "warnbox" }, h("span", { class: "spinner" }),
      ` Having trouble reaching the AI (try ${e.retry.attempt} of ${e.retry.max}): ${why}`));
  }
  if (live) {
    if (S.liveText) box.append(h("div", { class: "md" }, rendered(S.liveText, {}, "span"), h("span", { class: "caret" })));
    else if (parts[parts.length - 1]?.t === "user" && runningStep(e)) {
      // what the user wrote waits for the step it's on, not for it to think
      box.append(h("div", { class: "muted small" }, "It reads your message when its current step is done (a long one goes on in the background after a minute)."));
    }
    else if (S.thinking || !parts.length || parts[parts.length - 1].t === "user") {
      const t = S.thinkingFor || 0;
      box.append(h("div", { class: "thinking" }, h("span", { class: "spinner" }), t >= 20
        ? `Thinking it through: ${Math.floor(t / 60) ? `${Math.floor(t / 60)} min ` : ""}${t % 60}s so far${S.thinkingWords ? `, about ${S.thinkingWords.toLocaleString()} words` : ""}…`
        : "Thinking…"));
    }
  }
  if (!live && said) {
    box.append(h("div", { class: "msg-actions" }, h("button", { type: "button", class: "small ghost", title: "Copy this reply",
      onclick: () => guarded(async () => { await clipWrite(said); toast("Copied.", "ok", 2000); }) }, "Copy")));
  }
  if (e.error && e.error !== "stopped") box.append(h("div", { class: "err" }, `Something went wrong: ${e.error}`));
  if (e.error === "stopped") box.append(h("div", { class: "muted small" }, "Stopped."));
  if (box.childNodes.length || !out.length) out.push(box);
  if (out.length === 1) return out[0];
  const frag = document.createDocumentFragment();
  frag.append(...out);
  return frag;
}

// ---- what the sandbox is doing, while it works

const fmtFor = (sec) => {
  sec = Math.max(0, Math.round(sec));
  if (sec < 60) return `${sec} s`;
  if (sec < 3600) return `${Math.floor(sec / 60)} min ${sec % 60 ? `${sec % 60} s` : ""}`.trim();
  return `${Math.floor(sec / 3600)} h ${Math.floor((sec % 3600) / 60)} min`;
};
// what a busy program is doing, in the user's words
const PROGRAM_KIND = [
  [/^(cc1|cc1plus|cc1obj|clang|clang\+\+|gcc|g\+\+|c\+\+|cc|as|rustc|javac|go|tsc|valac|moc|uic|rcc|glib-compile-.*)$/, "compiling"],
  [/^(ld|ld\..+|collect2|mold|lld)$/, "linking"],
  [/^(make|gmake|ninja|meson|cmake|cargo|scons|gradle|mvn|bazel|autoconf|configure)$/, "building"],
  [/^(git|git-remote-http.*|index-pack)$/, "getting code"],
  [/^(apt|apt-get|dpkg|http|https|gpgv)$/, "installing packages"],
  [/^(curl|wget)$/, "downloading"],
  [/^(pip|pip3|python3?|npm|node|yarn|pnpm)$/, "running tools"],
  [/^(Xvfb|xvfb-run|xdotool|import|dbus-daemon|dbus-run-sessi)$/, "trying the app on a virtual screen"],
  [/^(appimagetool|mksquashfs|linuxdeploy)$/, "packaging"],
];
const CHECK_LABEL = { start: "starting a clean container", packages: "installing the build's packages", build: "building it" };

const runningStep = (entry) => (entry.parts || []).some((p) => p.t === "steps" && p.items.some((i) => i.status === "running" && !i.background));

function activityEl(a, entry) {
  const now = Date.now() / 1000;
  const box = h("div", { class: "activity small" });
  S.activityEl = box;               // the one in the chat, updated in place (handle's "activity"), held by reference
  const running = (entry.parts || []).filter((p) => p.t === "steps").flatMap((p) => p.items).filter((i) => i.status === "running");
  const cur = running[running.length - 1];
  if (a.check) {
    box.append(h("div", { class: "line" }, h("span", { class: "spinner" }),
      h("span", {}, `The app is building your new version in a clean container, to check it (${CHECK_LABEL[a.check.label] || a.check.label}) · ${fmtFor(now - a.check.since)}`)));
    if (a.check.last?.length) box.append(h("div", { class: "last" }, a.check.last[a.check.last.length - 1]));
  } else if (cur) {
    box.append(h("div", { class: "line" }, h("span", {}, "Now: "), h("span", { class: "what" }, `${TOOL_LABEL[cur.tool] || cur.tool} ${cur.summary}`),
      h("span", {}, ` · for ${fmtFor(now - cur.at)}`)));
  }
  for (const t of a.tasks || []) {
    const mine = cur && !t.background;           // the step above: only its output
    if (!mine) box.append(h("div", { class: "line" }, h("span", {}, t.background ? "In the background: " : "Running: "),
      h("span", { class: "what" }, t.description), h("span", {}, ` · ${fmtFor(now - t.since)}`)));
    if (t.last?.length) box.append(h("div", { class: "last", title: t.last.join("\n") }, t.last[t.last.length - 1]));
  }
  const kinds = new Map();
  for (const [name, n] of a.procs || []) {
    const kind = (PROGRAM_KIND.find(([re]) => re.test(name)) || [null, name])[1];
    kinds.set(kind, [...(kinds.get(kind) || []), n > 1 ? `${name} ×${n}` : name]);
  }
  const busy = [...kinds].map(([kind, names]) => names.length === 1 && names[0] === kind ? kind : `${kind} (${names.join(", ")})`);
  const idle = a.cpu !== null && a.cpu < 3;
  const share = a.cpu_share ?? a.cpu;
  const figures = [a.cpu === null ? "" : idle ? "processor idle" : `processor ${share}%`, a.mem ? `memory ${fmtBytes(a.mem)}` : ""].filter(Boolean);
  if (busy.length || figures.length) {
    box.append(h("div", { class: "line muted", title: "In its sandbox. Processor: 100% is all the processor power the sandbox may use (Settings)." },
      busy.length && !idle ? `Busy ${busy.join(", ")}` : "In the sandbox", figures.length ? ` · ${figures.join(" · ")}` : ""));
  }
  if (a.quiet >= 120 && (cur || a.check || (a.tasks || []).length)) {
    box.append(h("div", { class: "warnbox" }, `Nothing has happened in the sandbox for ${fmtFor(a.quiet)}. It may be waiting for a download, or stuck. If it stays like this, you can stop it and ask what happened.`));
  }
  return box;
}

const TOOL_LABEL = { Bash: "ran", Read: "read", Write: "wrote", Edit: "edited", MultiEdit: "edited", Glob: "looked for", Grep: "searched",
  WebFetch: "read the page", WebSearch: "searched the web for", Task: "worked on", Agent: "worked on", TodoWrite: "planned",
  "mcp__host__install_packages": "installed", "mcp__host__web_search": "searched the web for" };

function stepsEl(items, live, key = "") {
  const running = items.filter((i) => i.status === "running");
  const failed = items.filter((i) => i.status === "error").length;
  const cur = running[running.length - 1] || (live ? items[items.length - 1] : null);
  return h("details", { class: "steps", "data-key": key || null },
    h("summary", {}, live && running.length ? h("span", { class: "spinner" }) : "🛠",
      h("span", {}, `${live ? "Working in its sandbox" : "Worked in its sandbox"} · ${items.length} step${items.length > 1 ? "s" : ""}${failed ? ` (${failed} didn't work)` : ""}`),
      cur && live ? h("span", { class: "now" }, `— ${TOOL_LABEL[cur.tool] || cur.tool} ${cur.summary}`) : null),
    h("ol", {}, items.map((i, n) => h("li", { class: i.status },
      h("span", { class: "tool" }, TOOL_LABEL[i.tool] || i.tool), " ", h("span", { class: "what" }, i.summary || ""),
      i.output ? h("details", { "data-key": key ? `${key}-${n}` : null }, h("summary", { class: "small" }, "output"), h("pre", {}, i.output)) : null))));
}

// ---- a request to run something on this computer

const RISK = {
  read_only: { icon: "🔍", head: "Wants to look at something on your computer", cls: "" },
  modifying: { icon: "✏️", head: "Wants to change something on your computer", cls: "risk-modifying" },
  disruptive: { icon: "⚠️", head: "Wants to do something risky on your computer", cls: "risk-disruptive" },
};
const REVIEW = { ok: "✓ Second opinion: looks fine", care: "⚠ Second opinion: be careful", stop: "✗ Second opinion: don't run this" };

function reviewEl(review, stop) {
  if (!review?.status) return null;
  if (review.status === "checking") return h("div", { class: "review" }, h("span", { class: "spinner" }), " Getting a second opinion…",
    stop ? h("button", { class: "small ghost", onclick: stop }, "Stop") : null);
  if (review.status === "error") return h("div", { class: "review" }, `Second opinion not available: ${review.error}`);
  return h("div", { class: `review ${review.level}`, title: "Click to read it all",
    onclick: () => modal({ title: "Second opinion", body: h("div", {}, h("div", { class: "small muted" }, `${review.model}${review.tier === "e2ee" ? " · private" : ""}`), h("pre", {}, review.text)), buttons: [{ label: "Close" }] }) },
    h("b", {}, REVIEW[review.level] || `Second opinion: ${review.verdict || "?"}`), review.summary ? ` — ${review.summary}` : "",
    review.data ? h("div", { class: "small" }, `🔍 ${review.data}`) : null);
}

function requestCard(r) {
  const k = RISK[r.risk] || RISK.modifying;
  const settled = ["sent", "withheld", "declined", "cancelled", "failed"].includes(r.status);
  const card = h("div", { class: `card req ${k.cls}${settled ? " settled" : ""}` });
  const act = (action, body) => guarded(() => api("POST", `/api/requests/${r.id}/${action}`, body));
  card.append(h("div", { class: "head" }, `${k.icon} ${k.head}`, h("span", { class: "spacer" }),
    r.as_root ? h("span", { class: "chip warn", title: "Your computer will ask for your password" }, "🔑 admin") : null,
    r.sensitive?.length ? h("span", { class: "chip danger", title: r.sensitive.join("\n") }, "private data?") : null));
  if (r.purpose) card.append(h("div", { class: "purpose" }, r.purpose));
  if (r.status === "pending" && S.editing === r.id) {
    const ta = h("textarea", { class: "cmd", rows: 2, "data-key": `edit-${r.id}`, value: r.command });
    card.append(ta, h("div", { class: "actions" },
      h("button", { class: "small primary", onclick: async () => { await act("edit", { command: ta.value }); S.editing = null; renderChat(false); } }, "Save"),
      h("button", { class: "small", onclick: () => { S.editing = null; renderChat(false); } }, "Cancel")));
  } else {
    card.append(h("div", { class: "cmd" }, r.command));
  }
  if (r.edited) card.append(h("div", { class: "small muted" }, "You changed this command."));
  if (r.hidden?.length) card.append(h("div", { class: "warnbox" }, `Hidden characters were removed from this command (${r.hidden.join("; ")}). Coming from an AI, that's suspicious: read it carefully.`));
  if (r.rollback && r.risk !== "read_only") card.append(h("div", { class: "small muted" }, "To undo it later: ", h("code", {}, r.rollback)));
  // the AI called it read-only, but the local rules don't know it as a command that only reads:
  // it's shown as a change, and the card says why rather than leaving it to look like the AI's mistake
  else if (r.unconfirmed) card.append(h("div", { class: "small muted" }, "The AI calls this read-only; the local rules don't know the command, so check what it does."));
  const rv = reviewEl(r.review, () => act("review-stop"));
  if (rv) card.append(rv);

  if (r.status === "pending") {
    const reason = h("input", { type: "text", autocomplete: "off", placeholder: "Why not? (optional) Press Enter", class: "hidden", "data-key": `why-${r.id}` });
    reason.addEventListener("keydown", (e) => { if (e.key === "Enter") act("decline", { note: reason.value }); });
    card.append(h("div", { class: "actions" },
      h("button", { class: `small ${r.risk === "disruptive" ? "danger" : "primary"}`, onclick: () => runRequest(r) }, "Run it"),
      r.review?.status ? null : h("button", { class: "small", onclick: () => act("review") }, "Second opinion"),
      h("button", { class: "small", onclick: () => { S.editing = r.id; renderChat(false); } }, "Edit"),
      h("button", { class: "small ghost", onclick: () => {
        if (reason.classList.contains("hidden")) { reason.classList.remove("hidden"); reason.focus(); return; }
        act("decline", { note: reason.value });
      } }, "Don't run")), reason);
  } else if (r.status === "running") {
    card.append(h("div", { class: "row" }, h("span", { class: "spinner" }), "Running…", h("span", { class: "spacer" }),
      h("button", { class: "small", onclick: () => act("stop") }, "Stop")));
  } else if (r.status === "done") {
    const info = [r.still_running ? `didn't end when it was stopped after ${Math.round(r.seconds)}s`
      : r.timed_out ? `was stopped after ${Math.round(r.seconds)}s` : `finished${r.exit_code ? ` with an error (code ${r.exit_code})` : ""}`];
    if (r.redactions) info.push(`${r.redactions} secret${r.redactions > 1 ? "s" : ""} blanked out`);
    if (r.truncated) info.push("shortened");
    const out = h("textarea", { class: "out", spellcheck: "false", "data-key": `out-${r.id}`, value: r.preview });
    card.append(h("div", { class: "small muted" }, `It ${info.join(" · ")}. This is what the assistant would get: read it, and remove anything you'd rather not share.`));
    if (r.still_running) card.append(h("div", { class: "warnbox" }, `It may still be running${r.as_root ? " as administrator" : ""}. `
      + (r.as_root ? "To end it, restart the computer, or find it in your system monitor." : "To end it, find it in your system monitor.")));
    if (r.warnings?.length) card.append(h("div", { class: "warnbox" }, `The output contains text that looks aimed at an AI (${r.warnings.join("; ")}). The assistant is told to ignore such text, but check it.`));
    if (r.sensitive?.length) card.append(h("div", { class: "warnbox" }, `This may include private data: ${r.sensitive.join("; ")}.`));
    card.append(out, h("div", { class: "actions" },
      h("button", { class: "small primary", onclick: () => act("send", { text: out.value }) }, "Send it"),
      h("button", { class: "small ghost", onclick: () => act("withhold", {}) }, "Keep it private")));
  } else {
    const label = { sent: "✓ Sent to the assistant", withheld: "Ran it, kept the output private", declined: "Not run",
      cancelled: "Cancelled", failed: "Couldn't run" }[r.status];
    card.append(h("div", { class: "small muted" }, label, r.note && r.status !== "sent" ? ` — ${r.note}` : ""));
    if (r.status === "sent") card.append(h("details", { class: "small", "data-key": `got-${r.id}` }, h("summary", {}, "What it got"), h("pre", { class: "outview" }, r.sent_text || "(no output)")));
    if (r.status === "failed") card.append(h("pre", { class: "outview" }, r.output));
  }
  return card;
}

async function runRequest(r) {
  if (r.risk === "disruptive" || r.review?.level === "stop") {
    const ok = await confirmModal("Are you sure?", h("div", {},
      h("p", {}, r.review?.level === "stop" ? "The second opinion says not to run this." : "This could interrupt what you're doing, lose data or lock you out."),
      h("pre", { class: "cmd" }, r.command),
      r.rollback ? h("p", { class: "small" }, "To undo it: ", h("code", {}, r.rollback)) : h("p", { class: "small" }, "No way to undo it was given.")),
      "Run it anyway", "danger");
    if (!ok) return;
  }
  await guarded(() => api("POST", `/api/requests/${r.id}/run`));
}

// ---- a question

// ---- an offer to build: the app's own words on what it costs, and how big a change it might be

const MODEL_NAME = { "z-ai/glm-5.3": "GLM 5.3", "z-ai/glm-5.3-flash": "GLM 5.3 Flash", "private/glm-5-3": "private GLM 5.3", "private/deepseek-v4-1-flash": "private DeepSeek V4.1 Flash", "private/deepseek-v4-1-flash-1214": "private DeepSeek V4.1 Flash", "anthropic/claude-opus-5.5": "Claude Opus 5.5" };
const SIZE_TEXT = {
  simple: ["A simple fix", "a few lines in one or two places."],
  significant: ["A significant modification", "several files, or a new part of the app."],
  major: ["A major rewrite", "deep changes to how the app works: the most costly, and the most likely not to work out."],
};
function offerCost(sized) {
  const m = S.state.config.settings.builder_model;
  const range = "a few dollars for a simple fix, $50 or more for a big change";
  const routed = (S.state.config.settings.model_routes || {})[m];
  const who = m === "z-ai/glm-5.3" && !routed
    ? `With a NanoGPT subscription, GLM 5.3 builds on your subscription; without one, it's paid per use: ${range}.`
    : `On ${MODEL_NAME[m] || m}${routed ? ` (${routeText(routed)})` : ""} it's paid per use: ${range}. Set a spending limit on your NanoGPT key.`;
  return `${sized ? "" : "Nobody can tell from the outside whether this needs a few lines changed or a big part of the app rewritten. "}${who} It may take under an hour or several hours, and some changes don't work out.`;
}
function offerDetails(q) {
  const o = q.offer, size = SIZE_TEXT[o.size], out = [];
  if (o.upstream) out.push(h("div", { class: "small" }, h("span", { class: "muted" }, "From its official source: "), sourceText(o.upstream)));
  if (size) out.push(h("div", { class: `size ${o.size}` }, h("b", {}, `${size[0]}: `), size[1], o.size_reason ? h("div", { class: "small" }, o.size_reason) : null));
  if (q.status === "pending") {
    out.push(h("div", { class: "warnbox" }, h("b", {}, "What it costs. "), offerCost(!!size)));
    if (!size) out.push(h("div", { class: "small muted" }, "Not sure? “First, tell me how big a change it is” has it read the app's code first, without building anything: that costs a little, much less than a build."));
  }
  return out;
}

function questionCard(q) {
  const card = h("div", { class: `card question${q.offer ? " offer" : ""}` });
  const answered = q.status !== "pending";
  const picks = q.questions.map(() => ({ value: "" }));
  const submit = () => guarded(() => api("POST", `/api/questions/${q.id}`, { answers: picks.map((p) => p.value) }));
  q.questions.forEach((item, i) => {
    card.append(h("div", { class: "q" }, item.question));
    if (q.offer && i === 0) card.append(...offerDetails(q));
    if (answered) { card.append(h("div", { class: "small" }, "→ ", (q.answers || [])[i] || "")); return; }
    const opts = h("div", { class: "opts" });
    const free = h("input", { type: "text", autocomplete: "off", placeholder: item.options?.length ? "Or type your own answer" : "Your answer", "data-key": `q-${q.id}-${i}` });
    free.addEventListener("input", () => { picks[i].value = free.value; for (const b of opts.children) b.classList.remove("on"); });
    free.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
    for (const o of item.options || []) {
      opts.append(h("button", { class: "small", type: "button", title: o, onclick: (ev) => {
        for (const b of opts.children) b.classList.toggle("on", b === ev.target);
        picks[i].value = o; free.value = "";
        if (q.questions.length === 1) submit();
      } }, o));
    }
    card.append(opts, free);
  });
  if (!answered && (q.questions.length > 1 || !(q.questions[0].options || []).length)) {
    card.append(h("div", { class: "actions" }, h("button", { class: "small primary", onclick: submit }, "Answer")));
  }
  return card;
}

// ---- a delivered app

const KIND_LABEL = { appimage: "app", source: "source code", addon: "add-on" };
const HOME_LABEL = { gearlever: "Gear Lever", shelly: "Shelly", menu: "your apps menu", omarchy: "the Omarchy menu", files: "" };
const deliveryOf = (id) => (S.state.deliveries || []).find((x) => x.id === id);
const appOf = (d) => (S.state.apps || []).find((a) => a.id === d.app);

// how deep a delivered change goes, as the user is told it
const DEPTH_WARNING = {
  desktop: ["This changes part of your desktop itself.",
    "That's possible, but the more deeply something is woven into your system, the more problems a change can cause. Other parts of your desktop may still open the original, extras made for the installed one may not work in this copy, and every update needs a rebuild. Changing an ordinary app is much easier. Try it before you rely on it."],
  system: ["This changes something below your desktop.",
    "Parts like this are the most deeply woven into your system, and a change to them can cause problems that are hard to undo. Read what changed, and try it carefully."],
};

function reportEl(d) {
  if (!d.tested && !d.not_tested) return null;
  return h("details", { class: "report small", open: d.status === "new", "data-key": `report-${d.id}` }, h("summary", {}, "What was tested"),
    d.tested ? h("div", {}, h("b", {}, "In the sandbox: "), d.tested) : null,
    d.not_tested ? h("div", {}, h("b", {}, "Not tested: "), d.not_tested) : null);
}

function tryEl(d) {
  if (d.kind !== "appimage" || d.status !== "new") return null;
  const box = h("div", { class: "try" });
  if (d.try_steps?.length) box.append(h("div", { class: "small" }, h("b", {}, d.tried ? "While you try it:" : "When you try it, check:")),
    h("ul", { class: "small" }, d.try_steps.map((t) => h("li", {}, t))));
  if (d.tried) {
    box.append(h("div", { class: "actions" },
      h("span", { class: "small muted" }, "How did it go?"),
      h("button", { class: "small", onclick: () => guarded(async () => {
        await api("POST", `/api/deliveries/${d.id}/works`);
        if (inAppChat(d)) await api("POST", "/api/send", { message: `I tried ${d.name} ${d.version}: it works.` });
        else toast(`Noted: ${d.name} works on this computer.`, "ok", 2500); }) }, "It works"),
      h("button", { class: "small", onclick: () => guarded(() => tellAppChat(d, `I tried ${d.name} ${d.version} and `)) }, "Something's wrong"),
      d.app ? h("button", { class: "small ghost", onclick: () => guarded(() => startChat({ mode: "computer", app: d.app })) }, "Look into it on this computer") : null));
  }
  return box;
}

// whether the chat open now is about this build's app (a build's card shows in My apps too, from any chat)
const inAppChat = (d) => !!d.app && S.state.conversation?.mode === "app" && S.state.conversation?.app === d.app;

// where to say how a try went: the chat open now if it's the app's, else the chat the build came
// from, else a new chat about the app; `text` is put in the box, ready to finish and send
async function tellAppChat(d, text) {
  if (!inAppChat(d)) {
    let opened = false;
    if (d.conversation && S.state.conversation?.id !== d.conversation) {
      try { await api("POST", "/api/chats/open", { id: d.conversation }); opened = true; }
      catch (e) { if (!d.app || !/No conversation/.test(e.message)) throw e; }     // deleted: a new chat about the app
    }
    if (!opened && d.app) await api("POST", "/api/chats/new", { mode: "app", app: d.app });
  }
  closePanel();
  const input = $("#input"); input.value = text; input.focus(); autosize();
}

function deliveryCard(d) {
  const act = (a) => guarded(() => api("POST", `/api/deliveries/${d.id}/${a}`));
  const replaced = d.status === "replaced";
  const head = { installed: "✓ Installed", rejected: "Set aside", replaced: `Replaced by ${deliveryOf(d.replaced_by)?.version || "a newer version"}` }[d.status]
    || (d.port ? `📦 ${d.base_ref} is ready, with your changes` : d.replaces ? "📦 A new version is ready" : "📦 Ready for you");
  const card = h("div", { class: `card delivery${d.status === "installed" ? " installed" : ""}${replaced ? " settled" : ""}` },
    h("div", { class: "head" }, head, h("span", { class: "spacer" }),
      d.identical_to ? h("span", { class: "chip ok", title: "Your changes carried over exactly: the same patch you had before" }, "same change") : null,
      h("span", { class: "chip" }, KIND_LABEL[d.kind] || d.kind)),
    h("div", { class: "name" }, `${d.name} ${d.version}`),
    d.summary ? rendered(d.summary, { class: "md" }) : null,
    DEPTH_WARNING[d.integration] && !replaced ? h("div", { class: "warnbox depth" }, h("b", {}, DEPTH_WARNING[d.integration][0]), " ", DEPTH_WARNING[d.integration][1]) : null,
    replaced ? null : reportEl(d),
    replaced ? null : tryEl(d),
    d.by === "app" ? h("div", { class: "small muted" }, "Built by this app from the official release, with your saved changes and build steps.") : null,
    d.replaces && d.status === "new" ? h("div", { class: "small muted" }, `Installing it takes the place of ${deliveryOf(d.replaces)?.version || d.replaces}.`) : null,
    d.left_out?.length && !replaced ? h("div", { class: "small muted" }, `As you chose, it leaves out ${d.left_out.map((t) => `“${t}”`).join(" and ")}.`) : null,
    d.remake && !replaced ? h("div", { class: "small" }, `Made again, cleanly, from the official ${d.base_ref}${d.upstream ? ` (${sourceText(d.upstream)})` : ""}. Before, it was built on ${d.remake.base_ref || "?"}${d.remake.upstream && d.remake.upstream !== d.upstream ? ` from ${shortSource(d.remake.upstream)}` : ""}.`) : null,
    d.merged?.length && !replaced ? h("div", { class: "small muted" }, `${d.merged.map((t) => `“${t}”`).join(" and ")} ${d.merged.length > 1 ? "are" : "is"} part of ${d.base_ref} itself now, so ${d.merged.length > 1 ? "they're" : "it's"} no longer one of your changes.`) : null,
    d.grew?.length && !replaced ? h("div", { class: "warnbox" }, `To fit ${d.base_ref}, ${d.grew.map((t) => `“${t}”`).join(" and ")} changed more than usual. Try it carefully before you rely on it.`) : null,
    d.screenshots?.length && !replaced ? h("div", { class: "shots" }, d.screenshots.map((s) => authImg(`/api/deliveries/${d.id}/shots/${encodeURIComponent(s)}`))) : null);
  const btns = h("div", { class: "actions" });
  if (d.status === "installed") {
    btns.append(h("button", { class: "small primary", onclick: () => act("open") }, d.kind === "appimage" ? "Open it" : "Open the folder"));
  } else if (!["rejected", "replaced"].includes(d.status)) {
    if (d.kind === "appimage") btns.append(h("button", { class: `small${d.tried ? "" : " primary"}`, title: "Runs it once, without installing it",
      onclick: () => act("try") }, d.tried ? "Try it again" : "Try it first"));
    btns.append(h("button", { class: `small${d.kind === "appimage" && !d.tried ? "" : " primary"}`, onclick: () => installDelivery(d) }, "Install"));
  }
  btns.append(h("button", { class: "small", onclick: () => guarded(() => showDelivery(d.id)) }, "What changed?"));
  card.append(btns);
  if (d.installed_to && !replaced) card.append(h("div", { class: "small muted" }, d.installed_via && HOME_LABEL[d.installed_via] ? `In ${HOME_LABEL[d.installed_via]}: ` : "In ", h("code", {}, d.installed_to)));
  if (d.backups?.length) card.append(h("div", { class: "small muted" }, "Your own file of the same name was kept: ", h("code", {}, d.backups.join(", "))));
  return card;
}

// ---- an app of the user's, over time

const STEP_LABEL = { waiting: "waiting for another build", start: "starting a clean container to build in", packages: "installing its build tools", fetch: "getting the new version",
  apply: "putting your changes in", build: "building it", deliver: "checking the result" };

function appAct(a, action, body) { return api("POST", `/api/apps/${a.id}/${action}`, body); }
const failedChanges = (a, port) => Object.entries(port.changes || {}).filter(([, r]) => r === "failed")
  .map(([id]) => (a.changes || []).find((c) => c.id === id)?.title || id);

function releaseEl(a) {
  const u = a.update || {};
  if (a.building) {
    return h("div", { class: "update" }, h("div", { class: "row" }, h("span", { class: "spinner" }),
      h("b", {}, `Building ${a.building.tag} with your changes`), ` (${STEP_LABEL[a.building.step] || a.building.step})…`),
      h("div", { class: "small muted" }, "Building uses a lot of your computer's power, so it may be slower until it's done. You can keep using it."),
      h("div", { class: "actions" }, h("button", { class: "small ghost", onclick: () => guarded(() => appAct(a, "stop-build")) }, "Stop")));
  }
  if (S.checking?.has(a.id)) return h("div", { class: "small muted row" }, h("span", { class: "spinner" }), "Looking for a new version…");
  if (u.port?.status === "merged" && u.status === "available") {
    return h("div", { class: "small" }, `🎉 ${a.name} ${u.latest} has your change${(a.changes || []).length > 1 ? "s" : ""} itself: the project made ${(a.changes || []).length > 1 ? "them" : "it"} part of it. Its own version does what yours does.`);
  }
  // its build stopped by the user: not built by itself again; the card offers it
  const stopped = u.port?.status === "stopped" && u.port.tag === u.latest ? h("div", { class: "small muted" }, "You stopped its build. Build it whenever you like.") : null;
  // a look that failed (offline): said, beside what was known before it
  const lastLook = u.error && u.status !== "error" ? h("div", { class: "small muted" }, `Couldn't look for a newer version ${fmtDay(u.checked)}: ${u.error}`) : null;
  if (u.status === "available" && a.skip !== u.latest) {
    const sum = u.summary || {};
    const security = (u.security_lines || []).length || sum.security;
    const port = u.port?.status === "failed" ? u.port : null;
    const box = h("div", { class: `update${security ? " security" : ""}` },
      h("div", {}, h("b", {}, `🆕 ${a.name} ${u.latest} is out.`), security ? h("span", { class: "chip danger", style: "margin-left:6px" }, "security fixes") : null),
      sum.status === "checking" ? h("div", { class: "small row" }, h("span", { class: "spinner" }), "Summarising what's new…")
        : sum.status === "done" ? h("div", { class: "small" }, sum.summary || sum.text,
          sum.security ? h("div", { class: "small" }, h("b", {}, "Security: "), sum.security) : null)
        : sum.status === "error" ? h("div", { class: "small muted" }, `No summary: ${sum.error}`) : null,
      !sum.security && security ? h("div", { class: "small" }, h("b", {}, "Mentions security: "), u.security_lines.slice(0, 3).join(" · ")) : null,
      !port && a.schedule?.waiting === "scheduled" ? h("div", { class: "small" }, `Your version is built at ${fmtHour(S.state.config.settings.build_time)}, when your computer is quiet. Or build it now.`) : null,
      !port && a.schedule?.waiting === "battery" ? h("div", { class: "small" }, "Waiting to build: your computer is on its battery. It's built at the quiet time once it's plugged in (or now, if you like).") : null,
      stopped,
      port ? h("div", { class: "warnbox" }, failedChanges(a, port).length
        ? `${failedChanges(a, port).map((t) => `“${t}”`).join(" and ")} didn't fit the new version as ${failedChanges(a, port).length > 1 ? "they are" : "it is"}. The assistant can make ${failedChanges(a, port).length > 1 ? "them" : "it"} fit; the rest of your changes carried over by themselves.`
        : `${port.step === "error" ? "The build stopped with an error." : `Your changes didn't carry over by themselves (${STEP_LABEL[port.step] || port.step} failed).`} The assistant can finish it.`) : null,
      port && port.step !== "apply" && port.log ? portLogEl(port, `portlog-${a.id}`) : null,
      h("div", { class: "actions" },
        port && a.chat?.tag === u.latest ? chatButton(a, "primary")
          : port ? assistantButton(a)
          : a.kind === "appimage" ? h("button", { class: "small primary", onclick: () => rebuildApp(a) }, a.schedule?.waiting ? "Build it now" : `Build ${u.latest} with my changes`)
          : h("button", { class: "small primary", onclick: () => guarded(async () => { await appAct(a, "assistant"); closePanel(); }) }, `Update to ${u.latest}`),
        h("button", { class: "small", onclick: () => guarded(() => showChangelog(a)) }, "What's new?"),
        !sum.status || sum.status === "error" ? h("button", { class: "small", onclick: () => guarded(() => appAct(a, "summarize")) }, "Summarise it") : null,
        h("button", { class: "small ghost", onclick: () => guarded(() => appAct(a, "skip")) }, "Skip this version")),
      lastLook);
    return box;
  }
  if (u.status === "current") return lastLook ? h("div", {}, lastLook, h("div", { class: "small muted" }, `${a.base_ref} was the newest release at the last look.`))
    : h("div", { class: "small muted" }, `Up to date: ${a.base_ref} is the newest release (checked ${fmtDay(u.checked)}).`);
  if (u.status === "error") return h("div", { class: "small muted" }, `Couldn't check for a new version: ${u.error}`);
  if (u.status === "available" && a.skip === u.latest) return h("div", {}, h("div", { class: "small muted" }, `You skipped ${u.latest}. You'll hear about the next one.`), lastLook);
  return lastLook;
}

// where the app's code comes from: the project's own repository, which its updates follow
function sourceEl(a) {
  if (!a.upstream) return h("div", { class: "small muted" }, "Its own code, made for you: there's no project to follow for updates.");
  const page = a.upstream.replace(/\.git$/, "");
  return h("div", { class: "small source" }, h("span", { class: "muted" }, "Official source: "),
    page.startsWith("https://") ? h("a", { href: page, target: "_blank", rel: "noopener noreferrer", title: page }, `${sourceText(a.upstream)} ↗`) : sourceText(a.upstream),
    a.base_ref ? h("span", { class: "muted" }, ` · release ${a.base_ref}`) : null);
}

// ---- one app, shared with someone else (share.py): a .vibe file of its source, changes and build script

// first, what the file will hold: each change's title and notes, which the user can correct, and
// anything in them that came from this computer (the web search check's)
async function exportApp(a) {
  const p = await appAct(a, "share-preview");
  const fields = p.changes.map((c) => ({ c, title: h("input", { type: "text", value: c.title, maxlength: 120 }),
    notes: h("textarea", { class: "notes", rows: 6, spellcheck: "true", value: c.notes }) }));
  const flagged = (list) => list?.length ? h("div", { class: "warnbox small" },
    `Came from your computer, so check it before you share: ${list.map((x) => `“${x}”`).join(", ")}.`) : null;
  modal({ guard: true, title: `Share ${a.name}?`, body: h("div", {},
    h("p", { class: "small" }, `The file holds where ${a.name} comes from (${sourceText(p.upstream)}, ${p.base_ref}), how it's built, `
      + "and each of your changes: its code, and its title and notes as below. Not your chats, your key, your builds or "
      + "anything else about this computer. Whoever you give it to sees all of it, so correct anything here first."),
    ...fields.map(({ c, title, notes }) => h("div", { class: "field share-change" },
      h("span", {}, "Change"), title, notes, flagged(c.flags))),
    p.build_flags?.length ? h("div", {}, h("div", { class: "small" }, "How it's built:"), flagged(p.build_flags)) : null),
    buttons: [{ label: "Cancel" }, { label: "Save the file", kind: "primary", onClick: async () => {
      const notes = {};
      for (const { c, title, notes: n } of fields) {
        if (title.value.trim() !== c.title || n.value.trim() !== c.notes) {
          if (!n.value.trim()) throw new Error(`“${title.value.trim() || c.title}” needs notes: what it does, for whoever you give it to.`);
          notes[c.id] = { title: title.value.trim(), notes: n.value.trim() };
        }
      }
      exported(a, await appAct(a, "export", Object.keys(notes).length ? { notes } : undefined));
    } }] }).box.classList.add("wide");
}

function exported(a, out) {
  modal({ title: `${a.name} is ready to share`, buttons: [{ label: "Close" }], body: h("div", {},
    h("p", {}, "Saved as ", h("b", { class: "mono" }, out.name), ` in ${out.folder} (${fmtBytes(out.size)}).`),
    h("p", { class: "small muted" }, `It holds where ${a.name} comes from, the release it's built on, your changes with their notes, and how it's built. Not your chats, your key, your builds or anything about this computer. Whoever you give it to imports it in My apps, and their computer builds it from the official source.`),
    h("div", { class: "actions" }, h("button", { class: "small", onclick: () => guarded(() => api("POST", "/api/open-folder", { export: out.path })) }, "Show it in its folder"))) });
}

// a copy of the app itself, to run on another computer or keep (no updates come to that copy)
async function exportAppImage(a) {
  const out = await appAct(a, "export-appimage");
  modal({ title: `${a.name} ${out.version} is saved`, buttons: [{ label: "Close" }], body: h("div", {},
    h("p", {}, "Saved as ", h("b", { class: "mono" }, out.name), ` in ${out.folder} (${fmtBytes(out.size)}).`),
    // (a folder no program runs from: a FAT drive, say. Saved all the same)
    out.note ? h("div", { class: "warnbox small" }, out.note) : null,
    h("p", { class: "small" }, "It runs by itself on Linux computers as new as Ubuntu 24.04 or Mint 22 (most current distributions): copy it there, make it executable (right-click → Properties → Allow executing, or chmod +x), and open it. Nothing needs installing."),
    h("p", { class: "small muted" }, `That copy won't be kept up to date: here, My apps keeps ${a.name} updated. For someone who uses DA Vibe Manager, Share… is better: their copy is built from the official source and kept up to date too.`),
    h("details", { class: "small muted" }, h("summary", {}, "Its checksum"), h("code", { class: "mono hash" }, `sha256 ${out.sha256}`)),
    h("div", { class: "actions" }, h("button", { class: "small", onclick: () => guarded(() => api("POST", "/api/open-folder", { export: out.path })) }, "Show it in its folder"))) });
}

const patchEl = (text) => h("pre", { class: "patch small" }, (text || "").split("\n").map((l) => h("span", {
  class: l.startsWith("+") && !l.startsWith("+++") ? "add" : l.startsWith("-") && !l.startsWith("---") ? "del" : l.startsWith("@@") ? "hunk" : "" }, `${l}\n`)));
const REVIEW_LOOK = { ok: ["ok", "Looks safe"], care: ["warn", "Be careful"], stop: ["danger", "Don't install it"] };

// a reviewer's reading of a shared app's changes (not a command's second opinion: reviewEl)
function sharedReviewEl(r, compact) {
  if (!r || r.status === "checking") return h("div", { class: "small row" }, h("span", { class: "spinner" }), "A reviewer is reading its changes…");
  if (r.status === "error") return h("div", { class: "warnbox small" }, `Its changes couldn't be reviewed: ${r.error}. Read them yourself before you build it.`);
  const [cls, label] = REVIEW_LOOK[r.level] || ["", r.verdict || "Read by a reviewer"];
  return h("div", { class: `review ${cls}` }, h("div", {}, h("span", { class: `chip ${cls}` }, label), " ", h("span", { class: "small" }, r.summary)),
    r.concerns ? h("div", { class: "small" }, h("b", {}, "Worth knowing: "), r.concerns) : null,
    r.parts > 1 ? h("div", { class: "small muted" }, `Its changes were too long to read together, so each was read on its own (${r.parts} readings).`) : null,
    r.partial ? h("div", { class: "small muted" }, "A change was too long to read in full.") : null,
    r.binaries?.length ? h("div", { class: "small" }, h("b", {}, `${r.binaries.length} binary file${r.binaries.length > 1 ? "s" : ""} the reviewer can't read: `),
      r.binaries.map((b) => `${b.file.split("/").pop()} (${b.bytes != null ? fmtBytes(b.bytes) : "?"})`).join(", "),
      ". Check they're what the change needs (pictures, sounds, test data), not programs.") : null,
    !compact && r.text ? h("details", { class: "small" }, h("summary", {}, "What the reviewer said"), rendered(r.text, { class: "md" })) : null);
}

// the systems this version of the app is known to work on, and a way to say it works here
function worksEl(a) {
  const inst = a.installed;
  if (!a.works_on?.length && !inst) return null;
  return h("div", { class: "small row" },
    a.works_on?.length ? h("span", {}, h("span", { class: "muted" }, "Works on: "), a.works_on.join(" · ")) : h("span", { class: "muted" }, "Not confirmed to work anywhere yet."),
    inst && !a.works_here && a.kind === "appimage" ? h("button", { class: "small ghost", onclick: () => guarded(async () => {
      await api("POST", `/api/deliveries/${inst.build}/works`); toast(`Noted: ${a.name} works on this computer.`, "ok", 2500); }) }, "It works here") : null);
}

// a shared app made to work here: the copies elsewhere don't have that, so offer to share it back
function reshareEl(a) {
  const r = a.reshare;
  if (!r) return null;
  return h("div", { class: "update reshare" },
    h("div", {}, h("b", {}, `📤 Share this version of ${a.name}?`), ` It works on ${r.system} now.`),
    h("div", { class: "small" }, r.received
      ? `The person who gave you ${a.name} still has the version from before. If they (or anyone they share it with) use ${r.system}, it has the same problem you had. This version has your fix and still has everything theirs did.`
      : `Whoever you gave ${a.name} to has the version from before, without what changed since.`),
    h("div", { class: "small muted" }, `Share… saves a new .vibe file. When they import it, DA Vibe Manager sees it's a newer version of their ${a.name} and offers to update it, keeping any changes of their own.`),
    h("div", { class: "actions" }, h("button", { class: "small primary", onclick: () => guarded(() => exportApp(a)) }, "Share…"),
      h("button", { class: "small ghost", onclick: () => guarded(() => appAct(a, "reshare-later")) }, "Not now")));
}

// an app from someone else, or changes of theirs added to one of the user's: built when they say so
function importedEl(a) {
  const imp = a.imported;
  if (!imp || imp.built !== false || a.building) return null;
  const titles = (a.changes || []).filter((c) => (imp.changes || []).includes(c.id)).map((c) => c.title);
  const failed = a.update?.port?.status === "failed" && a.update.port.tag === a.base_ref;
  return h("div", { class: "update" },
    h("div", {}, h("b", {}, imp.update ? `Updated to the shared version${titles.length ? `: ${titles.join(" · ")}` : ""}.`
      : imp.into ? `Added from a shared app: ${titles.join(" · ")}.` : "Shared with you."),
      ` Not built yet: it's built from the official ${a.base_ref} with ${imp.into ? "all your changes" : "its changes"}.`),
    sharedReviewEl(imp.review, true),
    failed ? h("div", { class: "small" }, portWords(a.update.port),
      a.chat ? " The assistant was asked to finish it in a chat. Its build shows up here when it's done." : " The assistant can finish it in a chat.") : null,
    failed && a.update.port.step !== "apply" && a.update.port.log ? portLogEl(a.update.port, `portlog-${a.id}`) : null,
    h("div", { class: "actions" },
      failed && a.chat ? chatButton(a, "primary") : null,
      failed && !a.chat ? assistantButton(a) : null,
      h("button", { class: `small ${failed ? "ghost" : "primary"}`, onclick: () => guarded(async () => {
        if (imp.review?.level === "stop" && !(await confirmModal("Build it anyway?", "The reviewer said not to install these changes. Building it is safe (it happens in the sandbox), but read what it said before you install it.", "Build it"))) return;
        if (failed && a.chat && !(await confirmModal("Try building it again?", "Last time it couldn't be made by itself, so the same will probably happen again, and a new chat with the assistant starts (which costs money). To carry on with the one already working on it, use “Go to its chat”.", "Try again"))) return;
        await appAct(a, "build"); }) }, failed ? "Try again" : "Build it")));
}

// what came from another of the user's computers (sync/): changes to build here, a change both edited,
// an app removed there
function syncedEl(a) {
  const sy = a.synced;
  if (!sy) return null;
  const parts = [];
  if (sy.removed_on) parts.push(h("div", { class: "update" },
    h("div", {}, h("b", {}, `Removed on ${sy.removed_on.name}.`), " Remove it here too, or keep it on this computer (it stays here, and isn't synced back to it)."),
    h("div", { class: "actions" },
      h("button", { class: "small", onclick: () => removeApp(a) }, "Remove it here too"),
      h("button", { class: "small ghost", onclick: () => guarded(() => api("POST", `/api/sync/apps/${a.id}/keep`)) }, "Keep it here"))));
  const choices = new Map();                  // a change (or the build script) -> each other computer's version of it
  for (const c of sy.conflicts || []) choices.set(c.id, [...(choices.get(c.id) || []), c]);
  for (const [item, alts] of choices) {
    const title = alts[0].title;
    const mineTitle = item === "build" ? "this computer's build script" : `this computer's “${(a.changes || []).find((x) => x.id === item)?.title || title}”`;
    const who = alts.map((c) => c.from).join(" and ");
    const keep = (which) => guarded(() => api("POST", `/api/sync/apps/${a.id}/resolve`, { item, keep: which }));
    parts.push(h("div", { class: "update" },
      h("div", {}, h("b", {}, `${title}: changed on more than one computer.`),
        ` ${who} made ${alts.length > 1 ? "their" : "its"} own version${alts.length > 1 ? "s" : ""} of it too. Which one should this app keep? The one you choose replaces the others on every computer.`),
      h("div", { class: "actions" },
        h("button", { class: "small ghost", onclick: () => guarded(() => compareVersions(a, item)) }, "Compare them"),
        h("button", { class: "small", onclick: () => keep("mine") }, `Keep ${mineTitle}`),
        ...alts.map((c) => h("button", { class: "small", onclick: () => keep(c.peer) }, `Take ${c.from}'s`)))));
  }
  if (sy.built === false && !a.building && a.imported?.built !== false) {
    const titles = (a.changes || []).filter((c) => (sy.changes || []).includes(c.id)).map((c) => c.title);
    const failed = a.update?.port?.status === "failed" && a.update.port.tag === a.base_ref;
    parts.push(h("div", { class: "update" },
      h("div", {}, h("b", {}, sy.new ? `From ${sy.from}.` : `Changed on ${sy.from}${titles.length ? `: ${titles.join(" · ")}` : ""}.`),
        ` Not built on this computer yet: it's built from the official ${a.base_ref} with all its changes, in the sandbox.`),
      failed ? h("div", { class: "small" }, portWords(a.update.port), a.chat ? " The assistant was asked to finish it in a chat." : " The assistant can finish it in a chat.") : null,
      h("div", { class: "actions" },
        failed && a.chat ? chatButton(a, "primary") : null,
        failed && !a.chat ? assistantButton(a) : null,
        h("button", { class: `small ${failed ? "ghost" : "primary"}`, onclick: () => guarded(() => appAct(a, "build")) }, failed ? "Try again" : "Build it"))));
  }
  return parts.length ? h("div", {}, parts) : null;
}

// a change edited on more than one computer: each one's version, side by side, to choose from
async function compareVersions(a, item) {
  const x = await api("GET", `/api/sync/apps/${a.id}/compare?item=${encodeURIComponent(item)}`);
  let m;
  const choose = (keep) => guarded(async () => { await api("POST", `/api/sync/apps/${a.id}/resolve`, { item, keep }); m.close(); });
  const side = (label, v, keep, button) => h("div", { class: "compare-side" }, h("h3", {}, label),
    v.notes ? rendered(v.notes, { class: "md small" }) : null,
    h("pre", { class: "outview small" }, v.text || "(empty)"),
    h("div", { class: "actions" }, h("button", { class: "small", onclick: () => choose(keep) }, button)));
  m = modal({ title: x.title, buttons: [{ label: "Close" }], body: h("div", {},
    h("p", { class: "small muted" }, "Each of these computers made its own version. Whichever you keep replaces the others on every computer."),
    h("div", { class: `compare${x.theirs.length > 1 ? " three" : ""}` },
      side("This computer's", x.mine, "mine", "Keep this one"),
      ...x.theirs.map((t) => side(`${t.from}'s`, t, t.peer, `Take ${t.from}'s`)))) });
}

// what stopped the app's own build of it (AppManager.rebuild), in words
function portWords(port) {
  if (port.step === "error") return "The build stopped with an error.";
  if (port.step === "apply") return "Not all of the changes applied by themselves.";
  return `It didn't build by itself (${STEP_LABEL[port.step] || port.step} failed).`;
}
function portLogEl(port, key = "") {
  return h("details", { class: "small", "data-key": key || null }, h("summary", {}, "What it said"), h("pre", { class: "outview small" }, port.log.slice(-3000)));
}
function assistantButton(a) {
  return h("button", { class: "small primary", onclick: () => guarded(async () => { await appAct(a, "assistant"); closePanel(); }) }, "Let the assistant do it");
}

// the chat the assistant was asked to build an app in (AppManager.ask_assistant)
function chatButton(a, kind = "") {
  return h("button", { class: `small ${kind}`, onclick: () => guarded(async () => {
    await api("POST", "/api/chats/open", { id: a.chat.id }); closePanel(); }) }, "Go to its chat");
}

async function removeApp(a) {
  const inst = a.installed;
  const ok = await confirmModal(`Remove ${a.name}?`, h("div", {},
    h("p", {}, inst ? `${a.name} ${inst.version || ""} is uninstalled${HOME_LABEL[inst.via] ? ` from ${HOME_LABEL[inst.via]}` : ""}, and it goes from My apps with its builds and changes.`
      : `${a.name} goes from My apps, with its builds and changes.`),
    h("p", { class: "small" }, a.kind === "addon" && inst ? "Its files are taken out of the app's folder, and any of your own it set aside are put back." : a.kind === "source" && inst ? `The copy of its source code (${inst.path || "in your install folder"}) stays.` : ""),
    h("p", { class: "small muted" }, a.unshareable ? "Its chats stay in Chats." : "Its chats stay in Chats. To keep its changes, Share… it first: the .vibe file can be imported again.")), "Remove", "danger");
  if (!ok) return;
  let out;
  try {
    out = await appAct(a, "remove");
  } catch (e) {
    if (!inst || !/couldn't be uninstalled/.test(e.message)) throw e;
    if (!(await confirmModal("It couldn't be uninstalled", h("div", {}, h("p", {}, e.message),
      h("p", { class: "small" }, `Remove ${a.name} from My apps anyway? It stays installed, and you can remove it yourself${HOME_LABEL[inst.via] ? ` in ${HOME_LABEL[inst.via]}` : ""}.`)), "Remove it anyway", "danger"))) return;
    out = await appAct(a, "remove", { keep_installed: true });
  }
  toast(out?.left ? `${a.name} is removed. Left on your computer: ${out.left}` : `${a.name} is removed.`, out?.left ? "info" : "ok");
}

function importApp() {
  const file = h("input", { type: "file", accept: ".vibe" });
  const m = modal({ title: "Import an app", body: h("div", {},
    h("p", { class: "small" }, "Choose the .vibe file someone gave you. It's read first: nothing is built or installed until you say so."), file),
    buttons: [{ label: "Cancel" }, { label: "Next", kind: "primary", onClick: async () => {
      if (!file.files[0]) throw new Error("Choose the file first.");
      const res = await fetch("/api/share/upload", { method: "POST", headers: { "X-Token": TOKEN }, body: file.files[0] });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || data.detail || "The file couldn't be read.");
      importView(data);
    } }] });
  return m;
}

// how a shared file's version stands to the user's own copy of that app (share.relation), in words
function versionWords(c) {
  const theirs = c.changes.filter((x) => x.how === "theirs_newer").map((x) => x.title);
  const added = c.changes.filter((x) => x.how === "new").map((x) => x.title);
  const both = c.changes.filter((x) => x.how === "both").map((x) => x.title);
  const mine = c.changes.filter((x) => x.how === "mine_only").map((x) => x.title);
  const what = [...theirs.map((t) => `“${t}” changed`), ...added.map((t) => `“${t}” is new`),
    ...(["theirs_newer", "both"].includes(c.build) ? ["how it's built changed"] : [])];
  return { what: what.join(", "), both, mine };
}

function importView(v) {
  const a = v.app;
  const name = h("input", { type: "text", value: v.name });
  // what a file says of its version is only its word: anyone with an earlier copy could make one
  // that says it's newer, so updating is never chosen for the user
  let pick = {};
  const reviewBox = h("div", {}, sharedReviewEl(v.review));
  const radio = (checked, onpick, title, desc, extra) => h("label", { class: "radio" },
    h("input", { type: "radio", name: "into", checked, onchange: onpick }),
    h("div", {}, h("div", {}, title), desc ? h("div", { class: "small muted" }, desc) : null, extra || null));
  const copyNotes = v.copies.filter((c) => ["same", "older"].includes(c.verdict)).map((c) => h("div", { class: "warnbox small" },
    c.verdict === "same" ? `You have this version already: your ${c.name}. There's nothing to update.`
      : `Your ${c.name} is newer than this file: keep yours. If whoever sent it needs your version, use Share… on your ${c.name} and send them that.`));
  const choices = h("div", {},
    ...v.copies.filter((c) => ["newer", "both"].includes(c.verdict)).map((c) => {
      const w = versionWords(c);
      return radio(false, () => { pick = { update: c.id }; }, `Update your ${c.name} to this version`,
        (c.build === "theirs_newer" || c.build === "both" ? "It also changes how your app is built: read “How it's built” above first. " : "")
        + (c.verdict === "newer"
          ? `The file says it's a newer version of the ${c.name} you have, from the same shared app (only take its word if you know who sent it): ${w.what}.${w.mine.length ? ` Your own change${w.mine.length > 1 ? "s" : ""} (${w.mine.join(", ")}) stay.` : ""} It's built again on your release, and the ${c.name} you have stays installed until you install the new build.`
          : `You've both changed it since it was shared: ${w.what || "theirs differs"}. Updating takes theirs for ${w.both.length ? w.both.map((t) => `“${t}”`).join(", ") : "what they changed"}${w.mine.length ? `, and keeps yours for ${w.mine.join(", ")}` : ""}. Keeping it as an app of its own instead lets you try theirs first.`));
    }),
    radio(true, () => { pick = {}; }, "As an app of its own", "Next to any you have, with its own name: try it before it touches yours.", h("div", { class: "row small" }, "Its name:", name)),
    ...v.yours.map((x) => radio(false, () => { pick = { into: x.id }; }, `Add its changes to your ${x.name}`,
      `Yours has: ${x.changes.join(" · ") || "no changes yet"}. Theirs go on top; if they touch the same code as yours, the assistant may be needed to fit them together.`)));
  const body = h("div", {},
    h("p", {}, h("b", {}, a.name), " from ", sourceText(a.upstream), `, built on ${a.base_ref}.`),
    h("div", { class: "small" }, v.works_on.length ? `Known to work on: ${v.works_on.join(" · ")}.` : "Not confirmed to work anywhere yet.",
      v.works_on.includes(v.this_system) ? "" : ` Not tried on ${v.this_system} yet: if it doesn't work here, “It doesn't work on this computer” in My apps finds out why.`),
    h("div", { class: "small muted" }, "Check that this is the project's official source, not a copy of it: it's what the app is built from and updated from."),
    h("h3", {}, `Its change${a.changes.length > 1 ? "s" : ""}`),
    ...a.changes.map((c) => h("details", { class: "change" }, h("summary", {}, c.title, h("span", { class: "small muted" }, ` · ${c.lines} lines`)),
      c.notes ? rendered(c.notes, { class: "md small" }) : h("div", { class: "small muted" }, "It has no notes."), patchEl(c.patch))),
    h("details", { class: "small" }, h("summary", {}, "How it's built (in the sandbox)"), h("pre", { class: "outview small" }, v.build_script)),
    h("h3", {}, "A second opinion"), reviewBox,
    h("h3", {}, "Import it"), ...copyNotes, choices);
  const m = modal({ title: `Import ${a.name}?`, body, buttons: [{ label: "Cancel" }, { label: "Import", kind: "primary", onClick: async () => {
    const out = await api("POST", `/api/share/${v.token}/import`, { ...pick, name: name.value.trim() });
    setAppOpen(out.app, true);
    toast(pick.update ? `Your ${out.name} has the new version's changes. Build it in My apps when you're ready.`
      : `${out.name} is in My apps. Build it there when you're ready.`, "ok");
    openPanel("apps");
  } }] });
  m.box.classList.add("wide");
  const poll = setInterval(async () => {
    if (!document.body.contains(m.box)) { clearInterval(poll); return; }
    try {
      const now = await api("GET", `/api/share/${v.token}`);
      if (now.review.status !== "checking") { clearInterval(poll); reviewBox.replaceChildren(sharedReviewEl(now.review)); }
    } catch { clearInterval(poll); }
  }, 2000);
}

async function showChange(a, c) {
  const x = await api("GET", `/api/apps/${a.id}/changes/${encodeURIComponent(c.id)}`);
  modal({ title: c.title, buttons: [{ label: "Close" }], body: h("div", {},
    h("p", { class: "small muted" }, `Your change to ${a.name}${x.base_ref ? `, against its official ${x.base_ref}` : ""}${c.added ? `, first made ${fmtDay(c.added)}` : ""}. It's carried over to each new version.`),
    x.feature ? h("details", { open: true }, h("summary", { class: "small" }, "What it is"), rendered(x.feature, { class: "md" })) : null,
    x.patch ? h("details", {}, h("summary", { class: "small" }, "The change to the code"), h("pre", { class: "outview small" }, x.patch)) : null) });
}

const LOOK_LABEL = { day: "every day", week: "every week", month: "every month", manual: "only when you ask" };
const fmtHour = (hhmm) => { const [hh, mm] = (hhmm || "03:00").split(":").map(Number); return new Date(2000, 0, 1, hh, mm).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }); };
const buildLabel = (when) => ({ scheduled: `at ${fmtHour(S.state.config.settings.build_time)}`, auto: "straight away", ask: "when you say so" }[when] || when);

// this app's own choices: how often to look for new versions, and when to build them
function scheduleEl(a) {
  if (!a.upstream || !a.base_ref) return null;
  const s = a.schedule || {}, own = s.own || {}, set = S.state.config.settings;
  const sel = (key, options) => h("select", { onchange: (e) => guarded(() => appAct(a, "schedule", { [key]: e.target.value })) },
    options.map(([v, label]) => h("option", { value: v, selected: (own[key] || "") === v }, label)));
  return h("details", { class: "small schedule", "data-key": `schedule-${a.id}` },
    h("summary", {}, `Updates: looked for ${LOOK_LABEL[s.check_every] || s.check_every}, built ${buildLabel(s.build_when)}`),
    h("div", { class: "field" }, h("span", {}, "Look for new versions"),
      sel("check_every", [["", `Like my other apps (${LOOK_LABEL[set.check_every]})`], ["day", "Every day"], ["week", "Every week"],
        ["month", "Every month"], ["manual", "Only when I ask"]])),
    h("div", { class: "field" }, h("span", {}, "Build a new version with my changes"),
      sel("build_when", [["", `Like my other apps (${buildLabel(set.rebuild)})`], ["scheduled", `At ${fmtHour(set.build_time)}, when my computer is quiet`],
        ["auto", "Straight away"], ["ask", "When I say so"]])),
    h("div", { class: "small muted" }, "Building uses a lot of your computer's power for a while. The time is in Settings."));
}

// an app whose changes have become hard to carry over (built on a fork, or with others' code history in
// it): made again from the official project, each change made afresh on it
async function startAgain(a) {
  const ok = await confirmModal(`Start ${a.name} again, cleanly?`, h("div", {},
    h("p", {}, `The assistant makes ${a.name} again from the project's official source, with each of your changes (${(a.changes || []).map((c) => c.title).join(", ") || "none yet"}) made afresh on it, plus anything you'd like to add.`),
    h("p", { class: "small" }, "Worth it when updates no longer carry your changes over by themselves: for example when it was built on a fork, or pulled in code from other apps. Once it's clean, new versions usually build without the assistant."),
    h("p", { class: "small muted" }, `Your ${a.installed?.version || "current version"} stays as it is until you install the new one, which then takes its place. Building it again costs about what building it did.`)), "Start again");
  if (ok) await guarded(() => startChat({ mode: "app", app: a.id, remake: true }));
}

async function rebuildApp(a) {
  const ok = await confirmModal(`Build ${a.name} ${a.update.latest}?`, h("div", {},
    h("p", {}, `This app takes ${a.update.latest} from the official source, puts your changes in (${a.changes.map((c) => c.title).join(", ")}), and builds it.`),
    h("p", {}, "Building uses a lot of your computer's power for a while (minutes for a small app, longer for a big one), so it may be slower until it's done. If your changes don't fit the new version as they are, the assistant takes over, which is light on your computer."),
    h("p", { class: "small muted" }, `Your ${a.installed?.version || "current version"} stays until you install the new one.`)), "Build it");
  if (!ok) return;
  await guarded(() => appAct(a, "rebuild"));
}

async function checkApp(a) {
  S.checking = S.checking || new Set();
  S.checking.add(a.id); if (S.panel === "apps") openPanel("apps");
  try {
    const u = await appAct(a, "check");
    if (u.status === "none") toast(u.why, "info");
    else if (u.status === "current") toast(`${a.name} ${a.base_ref} is still the newest release.`, "ok");
  } catch (e) { toast(e.message, "error"); }
  finally { S.checking.delete(a.id); if (S.panel === "apps") openPanel("apps"); }
}

async function showChangelog(a) {
  const log = await api("GET", `/api/apps/${a.id}/changelog`);
  const u = a.update || {};
  const body = h("div", {},
    h("p", { class: "small muted" }, `What changed from ${log.since} to ${log.tag}${log.commit_count ? ` (${log.commit_count} changes by its developers)` : ""}. This comes from the project itself.`),
    // the project's own word, from whatever host its source is on (a shared app may name any): https only, as
    // the source's link is (sourceEl)
    /^https:\/\//i.test(log.page || "") ? h("p", { class: "small" }, h("a", { href: log.page, target: "_blank", rel: "noopener noreferrer" }, "The official release page ↗")) : null,
    u.security_lines?.length ? h("div", { class: "warnbox" }, h("b", {}, "Lines about security: "), h("ul", {}, u.security_lines.map((l) => h("li", {}, l)))) : null,
    log.notes ? h("div", {}, h("h3", {}, "Release notes"), rendered(log.notes, { class: "md" })) : null,
    ...Object.entries(log.news || {}).map(([name, text]) => h("div", {}, h("h3", {}, `New in ${name}`), h("pre", { class: "outview small" }, text))),
    log.commits?.length ? h("details", {}, h("summary", { class: "small" }, `Every change (${log.commits.length})`), h("pre", { class: "outview small" }, log.commits.join("\n"))) : null,
    !log.notes && !Object.keys(log.news || {}).length && !log.commits?.length ? h("p", {}, "The project didn't say what changed.") : null);
  modal({ title: `${a.name} ${log.tag}: what's new`, body, buttons: [{ label: "Close" }] });
}

function appCard(a, inList = false) {
  const inst = a.installed || null;
  const latest = a.latest;
  const pending = latest && latest.status === "new" ? latest : null;
  const card = h("div", { class: "card app" },
    h("div", { class: "head" }, inst ? `✓ You have ${inst.version}${HOME_LABEL[inst.via] ? `, in ${HOME_LABEL[inst.via]}` : ""}` : "Not installed yet",
      h("span", { class: "spacer" }), h("span", { class: "chip" }, KIND_LABEL[a.kind] || a.kind)),
    inList ? null : h("div", { class: "name" }, a.name),        // in the list, its line names it
    sourceEl(a),
    a.changes?.length ? h("div", { class: "changes" },
      h("div", { class: "small muted" }, `Your change${a.changes.length > 1 ? "s" : ""}, on top of it:`),
      a.changes.map((c) => h("div", { class: "small change" }, h("span", {}, c.title),
        c.added ? h("span", { class: "muted" }, ` · ${fmtDay(c.added)}`) : null,
        h("button", { type: "button", class: "small ghost", onclick: () => guarded(() => showChange(a, c)) }, "What changed?")))) : null,
    worksEl(a),
    reshareEl(a),
    importedEl(a),
    syncedEl(a),
    releaseEl(a),
    scheduleEl(a));
  if (inst && a.entry_missing) card.append(h("div", { class: "warnbox small" },
    h("b", {}, `${a.name} isn't in ${HOME_LABEL[inst.via] || "your apps menu"} any more. `),
    "It was removed there, but the app itself is still installed. Put it back, or remove it from My apps to uninstall it for good.",
    h("div", { class: "actions" }, h("button", { class: "small primary", onclick: () => guarded(async () => {
      await api("POST", `/api/deliveries/${inst.build}/install`); toast(`${a.name} is back in ${HOME_LABEL[inst.via] || "your apps menu"}.`, "ok"); }) }, "Put it back"))));
  const btns = h("div", { class: "actions" });
  btns.append(h("button", { class: "small", onclick: () => guarded(() => startChat({ mode: "app", app: a.id })) }, "Improve this app"));
  if (a.upstream || a.changes?.length) btns.append(h("button", { class: "small ghost", onclick: () => startAgain(a) }, "Start again, cleanly"));
  if (inst) btns.append(h("button", { class: "small primary", onclick: () => guarded(() => api("POST", `/api/deliveries/${inst.build}/open`)) }, a.kind === "appimage" ? "Open it" : "Open the folder"));
  if (inst || a.builds?.length) btns.append(h("button", { class: "small", onclick: () => guarded(() => startChat({ mode: "computer", app: a.id })) }, "It doesn't work on this computer"));
  // (source code: the earlier copy is still where it was put)
  if (a.previous && a.previous.build !== inst?.build && deliveryOf(a.previous.build) && a.kind !== "source") {
    btns.append(h("button", { class: "small", onclick: () => guarded(async () => {
      if (!(await confirmModal(`Go back to ${a.previous.version}?`, `${a.name} ${a.previous.version} is put back where ${inst?.version || "the newer one"} is now.`, "Go back"))) return;
      await appAct(a, "rollback"); toast(`Back to ${a.previous.version}.`, "ok"); }) }, `Go back to ${a.previous.version}`));
  }
  if (a.upstream && a.base_ref && !a.building && !S.checking?.has(a.id)) btns.append(h("button", { class: "small ghost", onclick: () => checkApp(a) }, "Check for a new version"));
  if (!a.unshareable) btns.append(h("button", { class: "small ghost", onclick: () => guarded(() => exportApp(a)) }, "Share…"));
  if (a.export_build) btns.append(h("button", { class: "small ghost", title: "Save a copy of the app to run on another computer",
    onclick: () => guarded(() => exportAppImage(a)) }, "Export AppImage"));
  if (!a.building) btns.append(h("button", { class: "small ghost danger", onclick: () => guarded(() => removeApp(a)) }, "Remove…"));
  card.append(btns);
  const builds = (a.builds || []).map(deliveryOf).filter(Boolean);
  const older = builds.filter((d) => d.id !== pending?.id && d.id !== inst?.build);
  return h("div", { class: "app-line" }, card, pending ? deliveryCard(pending) : null,
    older.length ? h("details", { class: "small muted older", "data-key": `older-${a.id}` }, h("summary", {}, `Earlier builds (${older.length})`), [...older].reverse().map(deliveryCard)) : null);
}

async function installDelivery(d) {
  const before = (S.state.deliveries || []).find((x) => x.id !== d.id && x.app && x.app === d.app && x.status === "installed");
  const home = S.state.app_homes || {};
  const choice = S.state.config.settings.app_home || "auto";
  const lives = choice !== "auto" ? choice : home.omarchy ? "omarchy" : home.shelly ? "shelly" : home.gearlever ? "gearlever" : "menu";
  const where = {
    appimage: (lives === "menu" ? `It's copied to ${S.state.config.settings.install_dir}, with an entry in your apps menu.`
      : lives === "omarchy" ? `It's copied to ${S.state.config.settings.install_dir}, and it's in the Omarchy menu (Super + Space) with your other apps.`
      : `It's added to ${HOME_LABEL[lives]}, with your other apps.`) + ` Your own ${d.name.replace(/ \(DVM\)$/, "")} from your distribution stays as it is, and nothing starts until you open it.`,
    source: `The source code is copied to ${S.state.config.settings.install_dir}/src.`,
    addon: `${(d.files || []).length > 1 ? "Its files are" : "It's"} copied into ${d.install_to}, where the app finds ${(d.files || []).length > 1 ? "them" : "it"} the next time it starts. If you already have a file of the same name there, it's kept, renamed.`,
  }[d.kind];
  const ok = await confirmModal(before ? `Install the update of ${d.name}?` : `Install ${d.name}?`, h("div", {},
    h("p", {}, where),
    d.kind === "addon" && d.files?.length ? h("pre", { class: "outview small" }, d.files.map((f) => `${d.install_to}/${f}`).join("\n")) : null,
    before ? h("p", { class: "small" }, `It takes the place of ${before.version}${d.kind === "appimage" ? " (you can go back to it from My apps)" : ""}.`) : null),
    "Install", "primary");
  if (!ok) return;
  const out = await guarded(() => api("POST", `/api/deliveries/${d.id}/install`));
  if (out) toast(`Installed. Click "Open it" to start it.`, "ok");
}

async function showDelivery(did) {
  const d = await api("GET", `/api/deliveries/${did}`);
  const pane = h("div", {});
  const views = {
    feature: () => rendered(d.feature, { class: "md" }),
    files: () => h("div", {}, h("pre", { class: "small" }, d.diffstat), h("pre", { class: "small muted" }, d.commits),
      h("p", { class: "small muted" }, d.base_ref ? `Based on ${d.upstream || "the official source"} at ${d.base_ref}.` : "Made from scratch: the change is all of it."),
      d.sha256 ? h("p", { class: "small mono" }, `sha256 ${d.sha256} · ${fmtBytes(d.size)}`) : null,
      d.tested ? h("p", { class: "small" }, `Tested: ${d.tested}`) : null),
    patch: () => h("pre", { class: "patch" }, d.patch.split("\n").map((l) => h("span", {
      class: l.startsWith("+") && !l.startsWith("+++") ? "add" : l.startsWith("-") && !l.startsWith("---") ? "del" : l.startsWith("@@") ? "hunk" : "" }, `${l}\n`))),
  };
  const tabs = h("div", { class: "tabs" });
  const show = (k) => { for (const b of tabs.children) b.classList.toggle("on", b.dataset.k === k); pane.replaceChildren(views[k]()); };
  for (const [k, label] of [["feature", "What was asked"], ["files", "Files"], ["patch", "The change"]]) {
    tabs.append(h("button", { class: "small", "data-k": k, onclick: () => show(k) }, label));
  }
  const m = modal({ title: `${d.name} ${d.version}`, body: pane, buttons: [{ label: "Close" }] });
  m.box.insertBefore(tabs, m.box.querySelector(".content"));
  show("feature");
}

// ------------------------------------------------------------------ setup

// building an app is many model calls: on a model paid per use it is real money on the user's key
const COST_NOTE = "Answering questions costs little, but building an app takes the AI many steps: on a model paid per use, like Claude Opus, a simple fix can cost a few dollars and a big change $50 or more, and nobody can tell which it is until the AI has read the app's code: before a build, you can ask it to find out how big a change it is first. Set a spending limit on your API key with your provider (at nano-gpt.com for NanoGPT), so it can never go beyond what you're happy to spend.";

// the key is in the keyring, which isn't open yet (just after login), or is locked: wait for it, don't ask
// again. The app never asks a locked keyring for its password by itself (its prompts piled up, one for each
// start): Unlock asks, once
function keyringScreen() {
  return h("div", { class: "setup" },
    h("h2", {}, "Waiting for your keyring"),
    h("p", {}, "Your API key is kept in your desktop's keyring (GNOME Keyring or KWallet), which isn't open yet. It usually opens a moment after you log in; if it stays locked, press Unlock and enter its password where your desktop asks for it. DA Vibe Manager carries on by itself as soon as it can read the key."),
    h("p", { class: "small muted" }, S.state.keyring_wait),
    h("div", { class: "actions" }, h("button", { class: "primary", onclick: () => guarded(() => api("POST", "/api/keyring/retry")) }, "Unlock")));
}

// the key is stored, but the app holds it back (the DA apps' standard: a key goes only to the address it was
// entered for, and never over plain http to another machine): the app's own words, as text, which say why and
// the way out; never the first run's screen, which would ask for a key already stored as though there were none
function heldKeyScreen() {
  return h("div", { class: "setup" },
    h("h2", {}, "Your API key isn't sent"),
    h("div", { class: "warnbox" }, S.state.assistant.error),
    h("p", { class: "small" }, "Nothing has been deleted: your key is still in your keyring."),
    h("div", { class: "actions" }, h("button", { class: "primary", onclick: () => { openPanel("settings"); $("#panel-body #settings-providers")?.scrollIntoView(); } }, "Open Settings → AI providers")));
}

// the assistant's provider has its key, but the assistant can't start on it (a model it can't send, an address
// missing): the app's own words, and Settings
function problemScreen() {
  return h("div", { class: "setup" },
    h("h2", {}, "The assistant can't start yet"),
    h("div", { class: "warnbox" }, S.state.assistant.error),
    h("div", { class: "actions" }, h("button", { class: "primary", onclick: () => openPanel("settings") }, "Open Settings")));
}

// a computer without Podman: what it is, and the app's own command to install it, run on the user's click
function podmanBox(p) {
  const ins = p.install || {};
  const what = (p.missing || []).includes("podman") ? "Podman" : "passt, which Podman needs to build the sandbox";
  const check = h("button", { class: "small", onclick: () => guarded(() => api("POST", "/api/workspace/start")) }, "I've installed it: check again");
  const docs = h("a", { href: "https://podman.io/docs/installation", target: "_blank", rel: "noopener noreferrer" }, "Podman's install guide");
  let how;
  if (ins.state === "installing") {
    how = [h("div", {}, h("span", { class: "spinner" }), " Installing… This can take a few minutes.",
      h("button", { class: "small ghost", onclick: () => guarded(() => api("POST", "/api/admin/cancel", { what: "podman" })) }, "Cancel")),
      h("div", { class: "small muted" }, "If your computer asks for your password, that's this install.")];
  } else if (p.can_install) {
    how = [h("div", { class: "small muted" }, "This runs, as administrator:"), h("pre", { class: "small mono cmd" }, p.command),
      h("div", { class: "actions" }, h("button", { class: "primary", onclick: () => guarded(() => api("POST", "/api/podman/install")) }, `Install ${(p.missing || []).includes("podman") ? "Podman" : "passt"}`), check),
      h("div", { class: "small muted" }, "Your computer asks for your password; this app never sees it. Or run it yourself in a terminal: ",
        h("code", { class: "mono" }, p.terminal))];
  } else {
    how = [p.terminal ? h("div", {}, "Run this in a terminal:", h("pre", { class: "small mono cmd" }, p.terminal))
      : h("div", {}, "Install Podman with your system's software manager, or see ", docs, "."), h("div", { class: "actions" }, check)];
  }
  return h("div", { class: "card podman" },
    h("div", {}, h("b", {}, `First, one thing to install: ${what}.`)),
    h("div", { class: "small" }, `Podman is the sealed sandbox the assistant works in, kept apart from your computer. It comes from ${p.distro || "your system"} itself, so it gets your system's security updates.`),
    ...how,
    ins.state === "failed" ? h("div", { class: "err small" }, ins.error,
      ins.output ? h("details", {}, h("summary", {}, "What it printed"), h("pre", { class: "small mono" }, ins.output)) : null) : null);
}

// the sandbox being prepared, while its downloads meet trouble: what's wrong, as it happens
function sandboxBox(w) {
  if (w.state !== "building" || !w.trouble) return null;
  const fallback = S.state.config?.settings?.image_fallback;
  return h("div", { class: "card podman" },
    h("div", {}, h("b", {}, "Preparing the assistant's sandbox is taking longer: its downloads are having trouble.")),
    h("div", { class: "small" }, w.trouble),
    w.step ? h("div", { class: "small mono muted" }, w.step) : null,
    h("div", { class: "small muted" }, "It keeps trying by itself for about ten minutes, and says so here if it gives up. ",
      fallback ? "If Ubuntu's snapshot server stays unavailable, it uses the other package source you chose in Settings."
        : h("span", {}, "If Ubuntu's snapshot server is often unavailable, you can let it use another package source: ",
          h("a", { href: "#", onclick: (e) => { e.preventDefault(); openPanel("settings"); $("#panel-body #settings-sandbox")?.scrollIntoView(); } }, "Settings → The sandbox"), ".")));
}

// on Omarchy: what it lacks for this app and its apps (usually nothing), and this app in its menu
function omarchyBox(o) {
  const ins = o.install || {};
  const setup = o.setup;
  const parts = [];
  if (setup || ins.state === "failed") {
    const list = (setup?.missing || []).map((m) => h("li", {}, h("code", {}, m.package), ` ${m.for}`));
    let how;
    if (ins.state === "installing") {
      how = [h("div", {}, h("span", { class: "spinner" }), " Installing…",
        h("button", { class: "small ghost", onclick: () => guarded(() => api("POST", "/api/admin/cancel", { what: "omarchy" })) }, "Cancel")),
        h("div", { class: "small muted" }, "If Omarchy asks for your password, that's this install.")];
    } else if (setup?.can_install) {
      how = [h("div", { class: "small muted" }, "This runs, as administrator:"), h("pre", { class: "small mono cmd" }, setup.command),
        h("div", { class: "actions" }, h("button", { class: "primary", onclick: () => guarded(() => api("POST", "/api/omarchy/install")) }, "Install")),
        h("div", { class: "small muted" }, "Omarchy asks for your password; this app never sees it. Or run it yourself in a terminal: ",
          h("code", { class: "mono" }, setup.terminal))];
    } else if (setup) {
      how = [h("div", {}, "Run this in a terminal:", h("pre", { class: "small mono cmd" }, setup.terminal))];
    }
    parts.push(setup ? h("div", {}, h("b", {}, "Omarchy needs a little more for your apps:")) : null,
      list.length ? h("ul", { class: "small" }, list) : null, ...(how || []),
      ins.state === "failed" ? h("div", { class: "err small" }, ins.error,
        ins.output ? h("details", {}, h("summary", {}, "What it printed"), h("pre", { class: "small mono" }, ins.output)) : null) : null);
  }
  // this app itself (not the apps it builds: those go in the menu by themselves when installed)
  if (!o.self_entry && !S.omarchyOfferHidden) {
    parts.push(h("div", { class: "small" }, h("b", {}, "DA Vibe Manager itself isn't in the Omarchy menu yet. "),
      "Put it there to start it with Super + Space, like your other apps."),
      h("div", { class: "actions" }, h("button", { class: setup ? "small" : "small primary", onclick: () => guarded(async () => {
        await api("POST", "/api/omarchy/self-entry"); toast("DA Vibe Manager is in the Omarchy menu.", "ok"); }) }, "Put DA Vibe Manager in the menu"),
      h("button", { class: "small ghost", onclick: () => { S.omarchyOfferHidden = true; openPanel("apps"); } }, "Not now")));
  }
  if (!parts.length) return null;
  return h("div", { class: "card podman" },
    h("div", { class: "small muted" }, `On Omarchy ${o.version || ""}, the apps built here go in the Omarchy menu by themselves.`), ...parts);
}

function setupScreen() {
  const key = h("input", { type: "password", placeholder: "Your NanoGPT API key", autocomplete: "off" });
  const go = h("button", { class: "primary", onclick: () => guarded(async () => {
    go.disabled = true;
    try { await api("POST", "/api/setup", { api_key: key.value }); toast("All set. The assistant is getting its sandbox ready.", "ok"); }
    finally { go.disabled = false; }
  }) }, "Get started");
  key.addEventListener("keydown", (e) => { if (e.key === "Enter") go.click(); });
  return h("div", { class: "setup" }, h("img", { src: "/static/icon.svg" }), h("h1", {}, "Hi! I'm your Linux helper."),
    S.state.podman ? podmanBox(S.state.podman) : null,
    h("p", {}, "Ask me how to do things on your computer, or what's wrong when something isn't working. If an app can't do what you want, I can often build you a version that can."),
    h("ul", { class: "points" },
      h("li", {}, "I work in a sealed sandbox. I can't see your files or touch your computer. I only see a file if you attach it."),
      h("li", {}, "When I need to look at or change something, I show you exactly what and why. Nothing runs until you say so."),
      h("li", {}, "You decide what I get to see of the results.")),
    h("p", { class: "small" }, "I run on NanoGPT. Paste your API key (it stays in your keyring, never in my sandbox). ",
      h("a", { href: "https://nano-gpt.com/api", target: "_blank", rel: "noopener noreferrer" }, "Get a key")),
    h("div", { class: "warnbox" }, h("b", {}, "Mind the cost. "), COST_NOTE),
    key, go,
    h("p", { class: "small" }, "Using Anthropic, or another provider? ", h("a", { href: "#", onclick: (e) => { e.preventDefault(); openPanel("settings"); $("#panel-body #settings-providers")?.scrollIntoView(); } }, "Add it in Settings → AI providers"),
      " instead."),
    h("p", { class: "small" }, "Moving from another computer? ", h("a", { href: "#", onclick: (e) => { e.preventDefault(); restoreBackup(); } }, "Restore a backup"),
      " to bring your apps, chats, settings and key."));
}

// ------------------------------------------------------------------ panels

function openPanel(name) {
  if (!S.state) return;               // nothing to show yet (until Nov 2026 Settings threw here, on an empty panel)
  S.panel = name;
  $("#panel").classList.remove("hidden");
  const body = $("#panel-body");
  $("#panel-title").textContent = { chats: "Chats", apps: "My apps", settings: "Settings", activity: "Sandbox activity" }[name];
  const scroll = body.scrollTop;
  // a section that has nothing to show is null: left out (replaceChildren would write "null")
  keepOpen(body, () => body.replaceChildren(
    ...{ chats: chatsPanel, apps: appsPanel, settings: settingsPanel, activity: activityPanel }[name]().filter((x) => x != null)));
  body.scrollTop = scroll;
}

function closePanel() { S.panel = null; $("#panel").classList.add("hidden"); }

function chatsPanel() {
  const list = h("div", { class: "section" }, h("div", { class: "muted" }, "Loading…"));
  api("GET", "/api/chats").then(({ chats }) => {
    list.replaceChildren(...chats.map((c) => h("div", { class: "list-item" },
      h("div", { class: "grow" }, h("div", {}, c.title),
        h("div", { class: "small muted" }, [c.mode === "app" ? `📦 ${chatAppName(c)}${c.remake ? ", made again" : ""}` : c.mode === "computer" ? (c.app ? `🩺 ${chatAppName(c)} here` : "🩺 Your computer") : "",
          c.started.replace("T", " ").slice(0, 16), `${c.messages} message${c.messages === 1 ? "" : "s"}`].filter(Boolean).join(" · "))),
      S.state.conversation?.id === c.id ? h("span", { class: "small muted" }, "open") : h("button", { class: "small", onclick: () => guarded(async () => {
        await api("POST", "/api/chats/open", { id: c.id }); closePanel(); }) }, "Open"),
      h("button", { class: "small ghost danger", onclick: () => guarded(async () => {
        const open = S.state.conversation?.id === c.id;
        if (!(await confirmModal("Delete this chat?", h("div", {}, h("p", {}, c.title),
          h("p", { class: "small muted" }, `It can't be brought back${open ? ", and a new chat opens in its place" : ""}. Apps it built stay in My apps.`)), "Delete", "danger"))) return;
        await api("POST", "/api/chats/delete", { ids: [c.id] }); openPanel("chats"); }) }, "Delete"))));
  }).catch((e) => list.replaceChildren(h("div", { class: "err" }, e.message)));
  return [h("button", { class: "primary", onclick: () => guarded(async () => { await api("POST", "/api/chats/new"); closePanel(); }) }, "＋ New chat"), list];
}

function appsPanel() {
  const omarchy = S.state.omarchy ? omarchyBox(S.state.omarchy) : null;
  return omarchy ? [omarchy, ...appsList()] : appsList();
}

function appsList() {
  const list = S.state.apps || [];
  const imp = h("div", { class: "row small" }, h("span", { class: "muted" }, "Someone shared an app with you?"),
    h("button", { class: "small", onclick: importApp }, "Import an app…"));
  if (!list.length) return [h("div", { class: "welcome" }, "Apps I build for you show up here, and I keep them up to date. Tell me what you wish an app could do, and if it's open source I can make you a version that does it.",
    h("div", {}, h("button", { class: "primary", onclick: pickApp }, "📦 Help me fix or add a feature to an app"))), imp];
  const byName = [...list].sort((x, y) => x.name.localeCompare(y.name, undefined, { sensitivity: "base" }));
  return [imp, h("div", { class: "app-list" }, ...byName.map(appRow))];
}

// which apps' cards are open in My apps (only a convenience: kept in this browser if it can be)
const OPEN_APPS_KEY = "dvm-open-apps";
function openApps() {
  if (!S.openApps) {
    try { S.openApps = new Set(JSON.parse(localStorage.getItem(OPEN_APPS_KEY) || "[]")); } catch { S.openApps = new Set(); }
  }
  return S.openApps;
}
function setAppOpen(id, open) {
  const set = openApps();
  if (open) set.add(id); else set.delete(id);
  try { localStorage.setItem(OPEN_APPS_KEY, JSON.stringify([...set])); } catch { /* not kept */ }
}

// what an app's line says at a glance: what you have, and anything waiting on you
function appBadges(a) {
  const u = a.update || {};
  const out = [];
  if (a.building) out.push(h("span", { class: "chip row" }, h("span", { class: "spinner" }), "Building"));
  else if (a.latest?.status === "new") out.push(h("span", { class: "chip ok" }, "Ready to install"));
  const importFailed = a.update?.port?.status === "failed" && a.update.port.tag === a.base_ref;
  if (a.imported?.built === false && !a.building) out.push(h("span", { class: "chip warn" }, importFailed && !a.chat ? "Didn't build" : "Not built yet"));
  else if (a.synced?.built === false && !a.building) out.push(h("span", { class: "chip warn" }, importFailed && !a.chat ? "Didn't build" : "Not built here yet"));
  if (a.synced?.conflicts?.length) out.push(h("span", { class: "chip warn" }, "Changed on two computers"));
  else if (u.port?.status === "failed" && u.status === "available" && !a.building) out.push(h("span", { class: "chip warn" }, "Needs the assistant"));
  else if (u.status === "available" && a.skip !== u.latest && !a.building && a.latest?.status !== "new") {
    const security = (u.security_lines || []).length || u.summary?.security;
    out.push(h("span", { class: `chip ${security ? "danger" : ""}`, title: security ? "It has security fixes" : "" }, `${u.latest} is out`));
  }
  if (a.reshare && !out.length) out.push(h("span", { class: "chip" }, "Share back?"));
  return out;
}

function appRow(a) {
  const open = openApps().has(a.id);
  const inst = a.installed;
  const row = h("button", { type: "button", class: "app-row", "aria-expanded": String(open), onclick: () => {
    setAppOpen(a.id, !open); openPanel("apps"); } },
    h("span", { class: "chev" }, open ? "▾" : "▸"),
    h("span", { class: "grow" }, h("span", { class: "name" }, a.name),
      h("span", { class: "small muted" }, inst ? ` · ${inst.version}` : " · not installed")),
    h("span", { class: "badges" }, ...appBadges(a)));
  return h("div", { class: `app-item${open ? " open" : ""}` }, row, open ? appCard(a, true) : null);
}

function activityPanel() {
  const w = S.state.workspace || {};
  const evs = S.state.network || [];
  const hosts = {};
  for (const e of evs) if (e.kind === "connect" && e.status === 200) hosts[e.host] = (hosts[e.host] || 0) + 1;
  return [
    h("div", { class: "section" }, h("h3", {}, "The sandbox"),
      h("div", { class: "small" }, { running: "Running.", building: "Being prepared…", starting: "Starting…", failed: "It couldn't start:", stopped: "Stopped.",
        needs_podman: "Waiting for Podman to be installed (see the chat).", removed: "Removed (Settings). It's made again when you start it." }[w.state] || w.state),
      w.state === "failed" && w.summary ? h("div", { class: "small err" }, w.summary) : null,
      w.state === "failed" ? (w.summary ? h("details", { "data-key": "build-log" }, h("summary", { class: "small" }, "What the build printed"), h("pre", { class: "small mono" }, w.error))
        : h("pre", { class: "small err" }, w.error)) : null,
      w.trouble && w.state === "building" ? h("div", { class: "warnbox" }, w.trouble) : null,
      w.unpinned_source ? h("div", { class: "small muted" }, `Its packages came from ${w.unpinned_source}, because Ubuntu's snapshot server was unavailable: they're Ubuntu's, but not the exact pinned versions.`) : null,
      w.step && w.state !== "running" ? h("div", { class: "small mono muted" }, w.step) : null,
      h("p", { class: "small muted" }, "The assistant lives in a sealed container: no access to your files, your network or this computer. It can reach public websites over HTTPS only, through this app, which lists every connection below."),
      w.state !== "running" ? h("button", { class: "small", onclick: () => guarded(() => api("POST", "/api/workspace/start")) }, "Start it") : null),
    searchesEl(evs),
    h("div", { class: "section" }, h("h3", {}, "Sites it reached"), h("div", { class: "small" }, Object.entries(hosts).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${k} (${n})`).join(", ") || "None yet.")),
    h("div", { class: "section" }, h("h3", {}, "Every connection"), evs.length ? h("table", { class: "netlog" }, h("tbody", {}, [...evs].reverse().slice(0, 200).map((e) => {
      const bad = e.refused || (e.status && e.status >= 400);
      const asked = ["model", "vision", "review"].includes(e.kind);     // of a model: how private it was
      return h("tr", { class: bad ? "bad" : "" }, h("td", { class: "muted" }, fmtTime(e.ts)), h("td", {}, connectionWhat(e), asked ? [" ", privacyMark(e)] : null),
        h("td", {}, bad ? `✗ ${e.refused || e.error || e.status}` : e.kind === "search" ? `✓ ${e.results} result${e.results === 1 ? "" : "s"}`
          : `✓${e.bytes_in != null ? ` ${fmtBytes(e.bytes_in)}` : ""}`));
    }))) : h("div", { class: "small muted" }, "None yet.")),
  ];
}

// How private a model request was (gateway.py): sealed end to end, or a TEE model's reply as its check found
// it (llm/tee.py check_reply). Anything short of verified says so in the mark itself, not only its tooltip
// (SealedLore's marks and the author's rule there: warn wherever it is less secure than wanted).
const TEE_MARKS = {
  checking: ["TEE · checking its signature…", ""],
  verified: ["TEE verified", "ok"],
  signed: ["TEE signed, text not compared", ""],
  failed: ["TEE ⚠ check failed", "danger"],
  unchecked: ["TEE ⚠ reply not verified", "warn"],
};
// What each mark means, and what is someone's word (SealedLore's TEE_MARK_TIPS, Nov 11 2026): for a model RedPill
// serves, the attested enclave is RedPill's gateway, and the machine that ran the model is the gateway's word.
// Every mark short of end-to-end encryption says the text passed NanoGPT in the clear
const TEE_CLEAR = " What was sent passed NanoGPT's servers in the clear: a private model is end-to-end encrypted instead.";
const TEE_TIPS = {
  checking: "This reply is being checked against the record its attested enclave signed.",
  verified: "TEE verified: the attested enclave's key signed this reply's record, and the record is for the exact text that came back (the price RedPill puts at a reply's end, which NanoGPT takes out, put back first). For a model RedPill serves, that enclave is RedPill's gateway, which passed the request on to the machine running the model: the gateway's signed receipt, read too, says that machine was verified, which is the gateway's word, not checked by this app, and that the reply was served after this request was sent. No measurement of the software is compared either." + TEE_CLEAR,
  signed: "TEE signed: the attested enclave's key signed this reply's record, but the text couldn't be compared with it (NanoGPT rebuilds this model's replies), so a change on the way here wouldn't show. As for a verified reply, the machine running the model is the gateway's word." + TEE_CLEAR,
  failed: "This reply doesn't match its record: not signed by the attested key, not the text that was signed, or its receipt doesn't hold (another key, another reply, one served before this request was sent, or a model that wasn't verified). The model is attested again before anything more is sent to it.",
  unchecked: "Not verified: no signed record of this reply could be read (this model's provider keeps none, as Chutes doesn't, or the check couldn't be reached), its record came with no receipt this app could read (which is what says when a reply was served), or the reply couldn't be compared with it (changed by NanoGPT in a way that couldn't be told from the price it takes out), so nothing shows it came from the enclave that was attested. NanoGPT routes each request, and a model may be served elsewhere when its provider is busy." + TEE_CLEAR,
};
// What a row of Sandbox activity was: the assistant's own (a model request, a site reached, a search) or one
// the app made for it (a picture described, a second opinion, a fetch refused)
function connectionWhat(e) {
  return e.kind === "model" ? `🤖 ${e.model || e.path}` : e.kind === "http" ? `http ${e.target}`
    : e.kind === "search" ? `🔎 ${e.provider ? `${e.provider}: ` : ""}${e.query}`
    : e.kind === "vision" ? `🖼 ${e.model} · describing a picture`
    : e.kind === "review" ? `🧐 ${e.model} · ${REVIEW_WHAT[e.purpose] || "second opinion"}`
    : e.kind === "fetch" ? `🌐 ${e.url}` : `${e.host}:${e.port}`;
}
// what the app asks its reviewer model for (Engine._review's purposes)
const REVIEW_WHAT = { second_opinion: "second opinion", shared_app_review: "reviewing a shared app", changelog_summary: "summarising a change log" };

// A TEE reply's check, come back after the reply went on (gateway._check_later, Engine._check_reply): the
// request it was (the assistant's, a second opinion, a picture described) is marked with what was found
function markChecked(network, check) {
  const req = network.find((e) => e.kind !== "tee_reply" && e.id && e.id === check.of);
  if (req) Object.assign(req, { tee: check.tee }, check.detail ? { tee_detail: check.detail } : {},
    check.upstream ? { tee_upstream: check.upstream } : {},
    typeof check.receipt === "boolean" ? { tee_receipt: check.receipt } : {});
  return req;
}

// A TEE reply's mark as Sandbox activity shows it: [its words, its colour, its tooltip], or null for none. Who ran
// its model, where Settings asks for it (models.upstream_view, llm/tee.py served_by), goes beside a mark whose
// receipt the name rests on, never beside a failed one, and what that means in its tooltip
function teeMark(e) {
  // A request whose whole reply never came (refused, stopped, cut short) has no check coming: the gateway no longer
  // names one (gateway.as_sent), and a line from before that, refused or broken off, reads as having no reply, not
  // "checking" for ever (DA Private Coder's, 6c26aa6)
  if (e.tee === "checking" && (e.error || (e.status !== undefined && e.status !== 200))) return null;
  const mark = TEE_MARKS[e.tee];
  if (!mark) return null;
  const up = ["verified", "signed"].includes(e.tee) ? e.tee_upstream : null;
  return [mark[0] + (up?.name ? ` · run by ${up.label || up.name}` : ""), mark[1],
    teeTip(e) + (e.tee_detail ? ` (${e.tee_detail})` : "") + (up?.words ? `\n\n${up.words}` : "")];
}

// Whether the reply's receipt was read under the attested keys and held (e.tee_receipt: models.reply_check), as for
// every reply verified or signed since Dec 30 2026. A row saved before may be verified by its key's signature
// alone: its tooltip says so, and what that shows; a row saved before Nov 13 2026 doesn't say whether one was read, and its tooltip says that.
function teeTip(e) {
  if (!["verified", "signed"].includes(e.tee) || e.tee_receipt === true) return TEE_TIPS[e.tee];
  if (e.tee_receipt !== false) return `${TEE_TIPS[e.tee]} Whether a receipt was read for this reply wasn't kept with it (it was saved by an earlier version).`;
  const compared = e.tee === "verified" ? "and the record is for the exact text that came back (the price RedPill puts at a reply's end, which NanoGPT takes out, put back first)"
    : "but the reply's text can't be compared with it (NanoGPT rebuilds this model's replies), so a change on the way here wouldn't show";
  return `Checked against the attested signing key: that key signed this reply's record, ${compared}. No receipt was read `
    + "(none came with the record, or the attestation kept no receipt keys to read one by). So for a model RedPill serves, "
    + "nothing here says the machine running the model was verified, or when the reply was served: the signature shows it "
    + "passed through the attested gateway. A reply checked today would read \"not verified\"." + TEE_CLEAR;
}

// the suite a sealed request went with (llm/tinfoil_v3.py): Tinfoil's V3 hpke-pq key, ML-KEM-768 with X25519, or an
// X25519 key (NanoGPT's relay's)
const POST_QUANTUM = "mlkem768-x25519";
const suiteWords = (sealing) => sealing === POST_QUANTUM ? "post-quantum" : "X25519 only";

function privacyMark(e) {
  if (e.private) return h("span", { class: "chip private", title: "Sealed end to end: only the attested enclave could read it."
    + (e.sealing ? `\nSealed with ${e.sealing === POST_QUANTUM ? "ML-KEM-768 with X25519 (post-quantum)" : "X25519 (not post-quantum)"}.` : "") },
    e.sealing ? `🔒 sealed · ${suiteWords(e.sealing)}` : "🔒 sealed");
  const mark = teeMark(e);
  if (!mark) return null;
  return h("span", { class: `chip${mark[1] ? ` ${mark[1]}` : ""}`, title: mark[2] }, mark[0]);
}

function searchesEl(evs) {
  const done = evs.filter((e) => e.kind === "search");
  if (!done.length) return null;
  const refused = done.filter((e) => e.refused).length;
  const cost = done.reduce((n, e) => n + (e.cost || 0), 0);
  const kept = done.filter((e) => !e.refused && !e.error && !e.keeps_nothing).length;
  return h("div", { class: "section" }, h("h3", {}, "Web searches"),
    h("div", { class: "small" }, `${done.length - refused} search${done.length - refused === 1 ? "" : "es"}${cost ? ` (about $${cost.toFixed(3)})` : ""}.`,
      refused ? ` ${refused} refused because ${refused === 1 ? "it" : "they"} held something from your computer.` : "",
      kept ? ` ${kept} went to a provider that isn't zero data retention.` : ""),
    h("p", { class: "small muted" }, "Searches go through NanoGPT to the search provider, in the clear. Only what's in the sandbox may be in them: the app refuses any search with something from your computer in it. Linkup keeps nothing (zero data retention); what the others keep is up to their own policies."));
}

// how private a model is, leading its note (llm/privacy.py Privacy.to_dict): its level's words, what protects it in the
// tooltip; for a model listed without it, its tier
function privacyChip(x) {
  const pv = x.privacy;
  if (pv?.kind) return h("span", { class: pv.level === "highest" ? "chip private" : "chip warn", title: pv.note || null },
    pv.kind === "sealed" ? `${pv.level_words} · sealed` : `${pv.level_words} · TEE`);
  if (pv?.note) return h("span", { class: "chip", title: pv.note }, pv.level_words);
  return x.tier === "e2ee" ? h("span", { class: "chip private" }, "private") : x.tier === "tee" ? h("span", { class: "chip" }, "TEE") : null;
}

// the three levels (llm/privacy.py), ranked: a helper of the assistant's chat is at its level or higher
const LEVEL_RANK = { highest: 2, partial: 1, none: 0 };
const LEVEL_WORDS = { highest: "the highest privacy", partial: "partial privacy", none: "no privacy" };
const levelOf = (x) => x.privacy?.level || (x.tier === "e2ee" ? "highest" : x.tier === "tee" ? "partial" : "none");
// a chat's record (Conversation.privacy, privacy.record_of) as its level
const recordLevel = (r) => r?.kind === "sealed" ? (r.service === "chutes" ? "partial" : "highest") : r?.kind === "tee" ? "partial" : "none";
// the level every model given the assistant's chat must keep (its quick tasks, its pictures, its reviewer): the
// assistant's, or the open chat's where that is higher
function helperFloor(st) {
  const s = st.config.settings;
  const asst = st.assistant?.privacy?.level || (/^\s*private\//i.test(s.builder_model || "") ? "highest" : /(^|\/)tee\//i.test(s.builder_model || "") ? "partial" : "none");
  const chat = st.conversation ? recordLevel(st.conversation.privacy || (st.conversation.sealed ? { kind: "sealed" } : null)) : "none";
  return LEVEL_RANK[chat] > LEVEL_RANK[asst] ? chat : asst;
}

// `floor`: models less private than it are shown greyed and can't be picked (the server refuses them too)
function pickModel(title, provider, onPick, floor = "") {
  const listEl = h("div", {}, h("div", { class: "muted" }, "Loading…"));
  const search = h("input", { type: "text", placeholder: "Filter… (opus, private, glm)", style: "width:100%;margin-bottom:6px" });
  let models = [];
  let m;
  const draw = () => {
    const q = search.value.trim().toLowerCase();
    listEl.replaceChildren(...models.filter((x) => !q || x.id.toLowerCase().includes(q)).slice(0, 300).map((x) => {
      const below = floor && LEVEL_RANK[levelOf(x)] < LEVEL_RANK[floor];
      return below
        ? h("div", { class: "list-item refused", style: "opacity:.45;cursor:not-allowed", "aria-disabled": "true",
            title: `${x.id} has ${LEVEL_WORDS[levelOf(x)]}, and the assistant's chat has ${LEVEL_WORDS[floor]}: it would be given it with less, so it can't be chosen here.` },
          h("div", { class: "grow mono" }, x.id), privacyChip(x))
        : h("div", { class: "list-item", style: "cursor:pointer", onclick: () => guarded(async () => { await onPick(x.id); m.close(); }) },
          h("div", { class: "grow mono" }, x.id), privacyChip(x));
    }));
  };
  search.addEventListener("input", draw);
  const levels = S.state.presets?.privacy_levels;
  m = modal({ title, body: h("div", {}, levels ? h("p", { class: "small muted" }, levels) : null, search, listEl), buttons: [{ label: "Close" }] });
  api("GET", `/api/models?provider=${encodeURIComponent(provider)}`).then((r) => { models = r.models; draw(); })
    .catch((e) => listEl.replaceChildren(h("div", { class: "err" }, e.message)));
}

// ---- which of NanoGPT's hosts runs a model (llm/routes.py): any choice but NanoGPT's own is paid per use

const ROUTE_LABEL = { subscription: "NanoGPT's own choice", speed: "Fastest overall", latency: "Fastest to start answering",
  throughput: "Fastest writing", price: "Cheapest", host: "A host I choose" };
const ROUTE_TIP = {
  subscription: "NanoGPT picks the host: included in a NanoGPT subscription, but it can be slow.",
  speed: "The host that finishes an answer soonest, as NanoGPT measures it (what NanoGPT calls :fast).",
  latency: "The host that starts answering soonest.",
  throughput: "The host that writes the most a second.",
  price: "The cheapest host.",
  host: "One you know is reliable. If it's down, NanoGPT uses another rather than stop the assistant in the middle of its work.",
};
// a model NanoGPT sends as it is: not sealed (private), attested (TEE) or Claude, which only Anthropic runs
const routable = (model) => !!model && !/^(private\/|anthropic\/|claude)/i.test(model) && !/(^|\/)tee\/|^phala\/|[-:]tee$/i.test(model);
function routeText(r) {
  if (!r) return ROUTE_LABEL.subscription;
  return `${r.priority === "host" ? r.host_name || r.host : ROUTE_LABEL[r.priority]} · ${r.fp8 === false ? "any precision" : "FP8 or better"}`;
}
function routeRow(model) {
  const r = (S.state.config.settings.model_routes || {})[model];
  return h("div", { class: "row small" }, `Host for ${MODEL_NAME[model] || model}:`, h("span", {}, routeText(r)), r ? h("span", { class: "chip warn" }, "paid per use") : null,
    h("button", { class: "small", onclick: () => routeDialog(model) }, "Change…"));
}
const hostSecs = (ms) => (ms == null ? "?" : `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)} s`);
const hostPrice = (x) => (x == null ? "?" : `$${x.toFixed(2)}`);
function routeDialog(model) {
  const body = h("div", {}, h("div", { class: "muted" }, "Asking NanoGPT which hosts run it…"));
  const m = modal({ title: `Which host runs ${MODEL_NAME[model] || model}`, body, buttons: [{ label: "Cancel" }] });
  m.box.classList.add("wide");
  api("GET", `/api/models/hosts?model=${encodeURIComponent(model)}`).then((d) => {
    if (!d.supported) {
      body.replaceChildren(h("div", {}, `NanoGPT runs ${model} itself: there's no host to choose.`));
      return;
    }
    const cur = d.route || { priority: "subscription", fp8: true };
    let pick = cur.priority, host = cur.host || "";
    const fp8 = h("input", { type: "checkbox", checked: cur.fp8 !== false, onchange: () => draw() });
    const radios = {};
    const hostRows = h("tbody", {});
    const table = h("table", { class: "hosts" },
      h("thead", {}, h("tr", {}, ["", "Host", "Precision", "Keeps your prompts?", "Where", "First word", "Tokens/s", "In $/M", "Out $/M", "Caches"].map((c) => h("th", {}, c)))),
      hostRows);
    const hostBox = h("div", { class: "hostbox" }, table);
    const auto = d.auto || {};
    const draw = () => {
      for (const [k, el] of Object.entries(radios)) el.checked = k === pick;
      hostBox.classList.toggle("hidden", pick !== "host");
      fp8.disabled = pick === "subscription";
      if (fp8.checked && host && !d.hosts.find((x) => x.id === host)?.fp8) host = "";
      const hosts = [...d.hosts].sort((a, b) => (b.available - a.available) || ((b.tokens_per_second || 0) - (a.tokens_per_second || 0)));
      hostRows.replaceChildren(...hosts.filter((x) => (x.available && (x.fp8 || !fp8.checked)) || x.id === host).map((x) => {
        const choose = () => { host = x.id; draw(); };
        return h("tr", { class: `${x.id === host ? "chosen" : ""}${x.available ? "" : " off"}`, onclick: x.available ? choose : null },
          h("td", {}, h("input", { type: "radio", name: "routehost", checked: x.id === host, disabled: !x.available })),
          h("td", {}, x.name), h("td", {}, x.precision || "not said"), h("td", { class: x.keeps_nothing ? "" : "warn" }, x.privacy),
          h("td", {}, x.region || "not said"), h("td", {}, hostSecs(x.first_token_ms)), h("td", {}, x.tokens_per_second ?? "?"),
          h("td", {}, hostPrice(x.input)), h("td", {}, hostPrice(x.output)), h("td", {}, x.caches ? "yes" : "no"));
      }));
    };
    const option = (k) => h("label", { class: "radio" },
      radios[k] = h("input", { type: "radio", name: "routeprio", onchange: () => { pick = k; draw(); } }),
      h("div", {}, h("div", {}, ROUTE_LABEL[k], k === "subscription" ? "" : h("span", { class: "chip warn", style: "margin-left:6px" }, "paid per use")),
        h("div", { class: "small muted" }, ROUTE_TIP[k],
          k === "subscription" && auto.tokens_per_second ? ` Now: ${hostSecs(auto.first_token_ms)} to the first word, ${auto.tokens_per_second} tokens a second.` : "")));
    body.replaceChildren(
      h("div", { class: "small muted" }, `NanoGPT runs ${model} on ${d.hosts.filter((x) => x.available).length} hosts. The figures are NanoGPT's own, measured now; a model that thinks first takes longer to its first word.`),
      ...["subscription", "speed", "latency", "throughput", "price", "host"].map(option),
      h("label", { class: "radio" }, fp8, h("div", {}, h("div", {}, "Only hosts that run it at FP8 or better"),
        h("div", { class: "small muted" }, "Hosts at lower precision (FP4) are quicker but make more mistakes. Hosts that don't say their precision are left out too."))),
      hostBox,
      h("div", { class: "warnbox" }, h("b", {}, "Paid per use. "),
        "Any choice but NanoGPT's own is billed at the host's price, plus NanoGPT's small fee, even with a NanoGPT subscription. Set a spending limit on your key at nano-gpt.com."));
    draw();
    const bar = m.box.querySelector(".buttons");
    bar.append(h("button", { class: "primary", type: "button", onclick: () => guarded(async () => {
      if (pick === "host" && !host) throw new Error("Choose the host.");
      const r = await api("POST", "/api/models/route", { model, route: { priority: pick, fp8: fp8.checked, host } });
      toast(r.route ? `${MODEL_NAME[model] || model} now runs on: ${routeText(r.route)}. Paid per use.` : `NanoGPT chooses the host for ${MODEL_NAME[model] || model} again.`, "ok");
      m.close();
    }) }, "Save"));
  }).catch((e) => body.replaceChildren(h("div", { class: "err" }, e.message)));
}

const SEARCH_PROVIDERS = ["perplexity", "kagi", "valyu", "tavily", "linkup", "brave", "sofya", "firecrawl", "exa"];
const SEARCH_LABEL = { perplexity: "Perplexity (detailed, with sources)", kagi: "Kagi (accurate links)" };

function searchSelect(key, current) {
  return h("select", { onchange: (e) => guarded(async () => { await api("POST", "/api/settings", { [key]: e.target.value }); toast("Saved.", "ok", 2000); }) },
    SEARCH_PROVIDERS.map((v) => h("option", { value: v, selected: current === v }, SEARCH_LABEL[v] || v[0].toUpperCase() + v.slice(1))));
}

function appsSettings(s, save) {
  const homes = S.state.app_homes || {};
  const select = (key, options) => h("select", { onchange: (e) => save({ [key]: e.target.value }) },
    options.map(([v, label]) => h("option", { value: v, selected: (s[key] || options[0][0]) === v }, label)));
  const auto = homes.omarchy ? "the Omarchy menu" : homes.shelly ? "Shelly" : homes.gearlever ? "Gear Lever" : "your apps menu";
  return h("div", { class: "section" }, h("h3", {}, "Your apps"),
    h("div", { class: "field" }, h("span", {}, "Look for new versions of my apps"),
      select("check_every", [["day", "Every day"], ["week", "Every week"], ["month", "Every month"], ["manual", "Only when I ask"]]),
      h("span", { class: "small muted" }, "While the sandbox runs, it asks each app's official source for new releases. Each app can choose its own, in My apps.")),
    h("div", { class: "field" }, h("span", {}, "When there's a new version, summarise what's new"),
      select("changelog_summary", [["auto", "Straight away (a second opinion reads the change log)"], ["manual", "Only when I ask"]])),
    h("div", { class: "field" }, h("span", {}, "Build the new version with my changes"),
      select("rebuild", [["scheduled", "At a quiet time"], ["ask", "When I say so"], ["auto", "Straight away"]]),
      h("span", { class: "small muted" }, "Building uses a lot of your computer's power for a while, so it may be slower until it's done. When the assistant has to step in, that part is light on your computer.")),
    h("div", { class: "field" }, h("span", {}, "The quiet time to build at"),
      h("div", { class: "row" }, h("input", { type: "time", value: s.build_time || "03:00", onchange: (e) => e.target.value && save({ build_time: e.target.value }) })),
      h("span", { class: "small muted" }, "If your computer is off or asleep then, it's built at that time the next day, not when you start it.")),
    h("label", { class: "radio" }, h("input", { type: "checkbox", checked: !!s.build_on_battery, onchange: (e) => save({ build_on_battery: e.target.checked }) }),
      h("div", {}, h("div", {}, "Build at the quiet time on battery too"), h("div", { class: "small muted" }, "Off: a build waiting for the quiet time waits until the laptop is plugged in. A build you start yourself, or one set to straight away, doesn't wait."))),
    h("div", { class: "field" }, h("span", {}, "Where installed apps live"),
      select("app_home", [["auto", `Automatic (${auto})`], ["gearlever", `Gear Lever${homes.gearlever ? "" : " (not installed)"}`],
        ["shelly", `Shelly${homes.shelly ? "" : " (not installed)"}`], ["menu", "Your apps menu (this app adds them)"],
        ...(homes.omarchy || s.app_home === "omarchy" ? [["omarchy", `The Omarchy menu${homes.omarchy ? "" : " (not Omarchy)"}`]] : [])]),
      !homes.gearlever && !homes.shelly && !homes.omarchy ? h("span", { class: "small muted" }, homes.flatpak
        ? "Tip: Gear Lever (from Flathub, in your Software Manager) keeps all your AppImages in one place. Once it's installed, apps built here go there."
        : "Apps built here are added to your apps menu.") : null));
}

// ------------------------------------------------------------------ backups

const fmtWhen = (ts) => new Date(ts * 1000).toLocaleString([], { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" });

function passwordFields(confirm) {
  const pw = h("input", { type: "password", autocomplete: "new-password", placeholder: "At least 10 characters: a few words you'll remember" });
  const again = confirm ? h("input", { type: "password", autocomplete: "new-password", placeholder: "The same again" }) : null;
  const value = () => {
    if (pw.value.length < 10) throw new Error("The password needs at least 10 characters.");
    if (again && again.value !== pw.value) throw new Error("The two passwords aren't the same.");
    return pw.value;
  };
  return { el: h("div", { class: "pw" }, pw, again), value, focus: () => pw.focus() };
}

// a backup now: with the saved password, or one chosen here (and, if they like, saved for automatic ones)
async function backupNow() {
  const b = S.state.backups || {};
  const run = async (body) => {
    const out = await api("POST", "/api/backups", body);
    // (a folder that can't make it readable by the user alone, a desktop's network share: kept, and said)
    toast(`Backed up: ${fmtBytes(out.size)}, in ${b.folder}.${out.note ? ` ${out.note}` : ""}`, "ok", out.note ? 15000 : 8000);
  };
  if (b.has_password) return guarded(() => run({}));
  const fields = passwordFields(true);
  const keep = h("input", { type: "checkbox", checked: true });
  modal({ guard: true, title: "Choose a password for your backups", body: h("div", {},
    h("p", { class: "small" }, "Your backup holds your apps, your chats and your API key, so it's locked with a password. You need it to restore the backup, on this computer or another one."),
    h("div", { class: "warnbox" }, h("b", {}, "Keep it somewhere safe. "), "Nobody can open a backup without its password, not even us."),
    fields.el,
    h("label", { class: "radio" }, keep, h("div", {}, h("div", {}, "Remember it in my keyring"), h("div", { class: "small muted" }, "Needed for automatic backups.")))),
    buttons: [{ label: "Cancel" }, { label: "Back up now", kind: "primary", onClick: async () => { await run({ password: fields.value(), save_password: keep.checked }); } }] });
  setTimeout(fields.focus, 0);
}

function changePassword() {
  const fields = passwordFields(true);
  modal({ guard: true, title: "A new password for your backups", body: h("div", {},
    h("p", { class: "small" }, "New backups use it. Backups you made before still open with the password they were made with."), fields.el),
    buttons: [{ label: "Cancel" }, { label: "Save it", kind: "primary", onClick: async () => { await api("POST", "/api/backups/password", { password: fields.value() }); toast("Saved in your keyring.", "ok", 3000); } }] });
  setTimeout(fields.focus, 0);
}

// restoring: a backup from the folder, or a file from elsewhere (another computer's); checked with its
// password first, then put in place of what's here once the user says so
// the backup folder didn't answer when it was last looked at (a share that has gone: nothing waits for it)
const UNREACHABLE_BACKUPS = "Your backup folder isn't answering (a drive that isn't plugged in, or a network share that has gone?), so its backups can't be listed or made until it is.";
// it answered with an input/output error (a network share that dropped, a failing drive)
const BACKUPS_IO_ERROR = "Your backup folder can't be read just now (it gave an input/output error: a network share that has dropped, or a failing drive?), so its backups can't be listed or made until it can.";

function restoreBackup() {
  const found = (S.state.backups || {}).found || [];
  const unreachable = (S.state.backups || {}).unreachable;
  let chosen = found.length ? { name: found[0].name } : null;
  const file = h("input", { type: "file", accept: ".dvmbackup" });
  const label = h("span", { class: "small muted" }, "");
  const list = h("div", { class: "pick-app" },
    unreachable ? h("div", { class: "warnbox small" }, (S.state.backups || {}).unreachable_why === "io" ? BACKUPS_IO_ERROR : UNREACHABLE_BACKUPS) : null,
    found.length ? h("div", { class: "small muted" }, "From your backup folder:") : null,
    found.slice(0, 8).map((f, i) => h("label", { class: "radio" }, h("input", { type: "radio", name: "bk", checked: i === 0, onchange: () => { chosen = { name: f.name }; } }),
      h("div", {}, h("div", {}, `${fmtWhen(f.at)}${f.auto ? " (automatic)" : ""}`), h("div", { class: "small muted" }, fmtBytes(f.size))))),
    h("div", { class: "small muted" }, found.length ? "Or a backup file from elsewhere (another computer, a USB drive):" : "Choose the backup file (from another computer, a USB drive…):"),
    h("div", { class: "row" }, file, label));
  file.addEventListener("change", () => { if (file.files[0]) { chosen = { upload: file.files[0] }; label.textContent = fmtBytes(file.files[0].size); for (const r of list.querySelectorAll("input[type=radio]")) r.checked = false; } });
  const pw = h("input", { type: "password", autocomplete: "current-password", placeholder: "The backup's password" });
  const which = async () => {
    if (!chosen) throw new Error("Choose a backup first.");
    if (chosen.name) return { name: chosen.name };
    if (!chosen.token) {
      label.textContent = "Reading it…";
      const res = await fetch("/api/restore/upload", { method: "POST", headers: { "X-Token": TOKEN }, body: chosen.upload });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || data.error || "The file couldn't be read.");
      chosen.token = data.file; label.textContent = fmtBytes(chosen.upload.size);
    }
    return { file: chosen.token };
  };
  modal({ guard: true, title: "Restore a backup", body: h("div", {}, list, h("div", { class: "field" }, h("span", {}, "Its password"), pw)),
    buttons: [{ label: "Cancel" }, { label: "Next", kind: "primary", onClick: async () => {
      const body = { ...(await which()), password: pw.value };
      const m = await api("POST", "/api/restore/peek", body);
      confirmRestore(body, m);
    } }] });
}

function confirmRestore(body, m) {
  const here = (S.state.apps || []).length;
  modal({ title: "Restore this backup?", body: h("div", {},
    h("p", {}, `Made ${fmtWhen(m.created)}, with ${m.apps.length} app${m.apps.length === 1 ? "" : "s"} and ${m.chats} chat${m.chats === 1 ? "" : "s"}${m.keys?.length ? ", and your API key" : ""}.`),
    m.apps.length ? h("ul", { class: "small" }, m.apps.map((a) => h("li", {}, a.name, a.changes?.length ? h("span", { class: "muted" }, `: ${a.changes.join(", ")}`) : null))) : null,
    h("div", { class: "warnbox" }, here || (S.state.chat || []).length
      ? "It takes the place of the apps and chats here now. Those aren't deleted: they're moved to a folder of their own, next to the app's data, in case you need them."
      : "It brings back your apps, your chats and your settings. This computer keeps its own: where apps are installed, and the sandbox's size."),
    h("p", { class: "small muted" }, "Afterwards your apps are ready to install, without building them again.")),
    buttons: [{ label: "Cancel" }, { label: "Restore it", kind: "primary", onClick: async () => restored(await api("POST", "/api/restore", body)) }] });
}

function restored(out) {
  const ready = () => (S.state.apps || []).map((a) => (S.state.deliveries || []).find((d) => d.app === a.id && d.status === "new" && d.kind === "appimage")).filter(Boolean);
  modal({ title: "Your apps are back", body: h("div", {},
    h("p", {}, `${out.apps.length} app${out.apps.length === 1 ? "" : "s"} and ${out.chats} chat${out.chats === 1 ? "" : "s"} were restored. Your apps are ready to install: they don't need building again.`),
    out.aside ? h("p", { class: "small muted" }, `What was here before is kept in ${out.aside}.`) : null,
    ...(out.warnings || []).map((w) => h("div", { class: "warnbox small" }, w)),
    out.sessions ? null : h("p", { class: "small muted" }, "Your old chats are all there to read. The assistant's own memory of them wasn't in the backup (the sandbox wasn't running then), so if you carry one on, it starts afresh.")),
    buttons: [{ label: "Later" }, { label: "Install them all", kind: "primary", onClick: async () => {
      let n = 0;
      for (const d of ready()) { await api("POST", `/api/deliveries/${d.id}/install`); n++; }
      toast(n ? `Installed ${n} app${n === 1 ? "" : "s"}.` : "There was nothing to install.", "ok", 6000);
    } }] });
}

function backupSettings(s, save) {
  const b = S.state.backups || {};
  const folder = h("input", { type: "text", value: s.backup_dir || "" });
  const last = b.last ? `Last backup: ${fmtWhen(b.last.at)} (${fmtBytes(b.last.size)}${b.last.auto ? ", automatic" : ""}).` : "No backup yet.";
  return h("div", { class: "section" }, h("h3", {}, "Backups"),
    h("div", { class: "small muted" }, "Your apps exist only here and in the sandbox. A backup holds everything needed to restore them on this computer or another one: your apps and their changes, the installed version of each, your chats, settings and API key, locked with your password."),
    b.running ? h("div", { class: "small row" }, h("span", { class: "spinner" }), b.running.what === "restore" ? "Restoring…" : "Backing up…")
      : h("div", { class: "small" }, last),
    !b.running && b.last?.note && b.last.path?.startsWith(`${b.folder}/`) ? h("div", { class: "small muted" }, b.last.note) : null,
    b.error ? h("div", { class: "warnbox small" }, `The last ${b.error.auto ? "automatic " : ""}backup failed: ${b.error.text}`) : null,
    b.unreachable ? h("div", { class: "warnbox small" }, UNREACHABLE_BACKUPS) : null,
    h("div", { class: "actions" },
      h("button", { class: "small primary", disabled: !!b.running, onclick: backupNow }, "Back up now"),
      h("button", { class: "small", disabled: !!b.running, onclick: restoreBackup }, "Restore…"),
      h("button", { class: "small ghost", onclick: () => guarded(() => api("POST", "/api/backups/open-folder")) }, "Open the folder")),
    h("div", { class: "field" }, h("span", {}, "Back up automatically"),
      h("select", { onchange: (e) => save({ backup_auto: e.target.value }) },
        [["off", "Never"], ["day", "Every day"], ["week", "Every week"], ["change", "After each new app or change"]].map(([v, l]) => h("option", { value: v, selected: s.backup_auto === v }, l))),
      s.backup_auto !== "off" && !b.has_password ? h("span", { class: "small warn" }, "Choose a password first (Back up now): automatic backups need it in your keyring.") : null,
      h("span", { class: "small muted" }, `The newest ${s.backup_keep || 5} automatic backups are kept.`)),
    h("div", { class: "field" }, h("span", {}, "Back up to"),
      h("div", { class: "row" }, folder, h("button", { class: "small", onclick: () => save({ backup_dir: folder.value.trim() }) }, "Save")),
      h("span", { class: "small muted" }, "A USB drive, or a folder your cloud storage keeps (Dropbox, Nextcloud…), keeps them safe if this computer fails.")),
    b.has_password ? h("div", { class: "small" }, "Your backup password is in your keyring. ",
      h("button", { class: "small ghost", onclick: changePassword }, "Change it"),
      h("button", { class: "small ghost", onclick: () => guarded(async () => {
        if (!(await confirmModal("Forget the backup password?", "Automatic backups stop until you choose one again. Backups you have still open with it.", "Forget it"))) return;
        await api("POST", "/api/backups/password", { password: "" }); }) }, "Forget it")) : null);
}

// the user's other computers (sync/): the group's members, adding one with a code, removing one, leaving
function syncSettings() {
  const sy = S.state.sync || {};
  const p = sy.pairing;
  const members = sy.members || [];
  const live = p && !["done", "failed", "cancelled"].includes(p.step);
  const name = h("input", { type: "text", value: sy.name || "", style: "width:180px" });
  const torWords = ["connecting", "starting"].includes(sy.tor?.step) ? ` ${sy.tor.words}` : "";
  const cancel = h("button", { class: "small ghost", onclick: () => guarded(async () => {
    await api("POST", "/api/sync/cancel"); await api("POST", "/api/sync/dismiss"); }) }, "Cancel");
  const ok = h("button", { class: "small", onclick: () => guarded(() => api("POST", "/api/sync/dismiss")) }, "OK");
  const digits = p?.digits ? h("div", { class: "small muted" }, "Both computers show ", h("b", {}, p.digits),
    ": if you can see the other one, check it shows the same (if it doesn't, remove it).") : null;
  const errorEl = p?.error ? h("div", { class: "small warn" }, p.error) : null;
  const decide = (same) => guarded(() => api("POST", "/api/sync/decide", { same }));
  let pairingEl = null;
  if (p?.step === "check") {
    pairingEl = h("div", { class: "update" },
      h("div", {}, h("b", {}, "Do both computers show these numbers?")),
      h("div", { class: "pair-digits" }, p.digits),
      h("div", { class: "small muted" }, `This computer and ${p.with} each worked them out from what both sent: if they're the same on both screens, nobody came between them.`,
        p.other === "same" ? h("b", {}, ` ${p.with} says they match.`) : null),
      h("div", { class: "actions" },
        h("button", { class: "small primary", onclick: () => decide(true) }, "They match"),
        h("button", { class: "small", onclick: () => decide(false) }, "They don't"), cancel));
  } else if (p?.step === "deciding") {
    pairingEl = h("div", { class: "update" },
      h("div", { class: "small row" }, h("span", { class: "spinner" }), `Waiting for ${p.with} to say whether they match…`),
      h("div", { class: "actions" }, cancel));
  } else if (p && live && p.role === "show") {
    // nobody needs to be here for the code to work; with both screens in view, the numbers can be checked first
    const checkEl = ["starting", "publishing", "waiting"].includes(p.step) ? h("label", { class: "radio" },
      h("input", { type: "checkbox", checked: !!p.check, onchange: (e) => guarded(() => api("POST", "/api/sync/check", { on: e.target.checked })) }),
      h("div", {}, h("div", { class: "small" }, "I can see both screens: check the numbers on both before it's added"))) : null;
    pairingEl = h("div", { class: "update" },
      h("div", {}, h("b", {}, "On the computer to add,"), " open DA Vibe Manager, Settings → Your other computers → I have a code, and type:"),
      h("div", { class: "pair-code" }, p.code),
      checkEl,
      p.step === "adding" ? h("div", { class: "small row" }, h("span", { class: "spinner" }), `Adding ${p.with}…`)
        : ["starting", "publishing"].includes(p.step) ? h("div", { class: "small row" }, h("span", { class: "spinner" }), `Getting the code ready on the Tor network…${torWords}`)
        : h("div", { class: "small muted" }, `Waiting since ${fmtWhen(p.since)}. The code has no time limit: it works once, whenever the other computer is ready, from anywhere, until you cancel it. Keep this computer on, with DA Vibe Manager running, until then.`),
      errorEl, h("div", { class: "actions" }, cancel));
  } else if (p && live) {
    pairingEl = h("div", { class: "update" },
      h("div", { class: "small row" }, h("span", { class: "spinner" }), p.step === "starting" ? `Starting Tor…${torWords}`
        : p.step === "adding" ? `Adding this computer, with ${p.with}…` : "Looking for the computer showing the code, on the Tor network…"),
      h("div", { class: "small muted" }, "It keeps looking until that computer is on and showing the code, however long that takes (it can be off just now). You can close this: it goes on, even after a restart."),
      errorEl, h("div", { class: "actions" }, cancel));
  } else if (p?.step === "done") {
    pairingEl = h("div", { class: "update" },
      h("div", { class: "small ok" }, p.role === "show" ? `${p.with} was added to your computers.` : `This computer was added to your computers, with ${p.with}.`,
        " Your apps sync between them whenever they're on."),
      p.checked ? h("div", { class: "small muted" }, `The numbers were checked on both screens (${p.digits}).`) : digits,
      h("div", { class: "actions" }, ok));
  } else if (p?.step === "failed") {
    pairingEl = h("div", { class: "warnbox small" }, p.error || "It didn't work.", h("div", { class: "actions" }, ok));
  }
  const removedEl = sy.removed ? h("div", { class: "warnbox small" },
    `${sy.removed.by} removed this computer from your computers (${fmtWhen(sy.removed.at)}). Its apps stay here, but don't sync any more. To sync again, add it with a code shown on one of the others.`,
    h("div", { class: "actions" }, ok)) : null;
  const rows = members.map((x) => h("div", { class: "row small" },
    h("b", {}, x.name),
    h("span", { class: "muted" }, x.syncing ? "syncing…"
      : x.error && !x.synced && x.new ? "getting ready: a computer just added can take a few minutes to be found on Tor"
      : x.error ? `can't be reached just now: ${x.error}` : x.synced ? `synced ${fmtWhen(x.synced)}` : "not synced yet"),
    h("button", { class: "small ghost", onclick: () => guarded(async () => {
      if (!(await confirmModal(`Remove ${x.name}?`, `It stops syncing with all your computers: each one hears of it. What it has stays on it, and it's told it was removed when it's next on. To add it again later, show a new code.`, "Remove", "danger"))) return;
      await api("POST", `/api/sync/members/${x.id}/remove`); }) }, "Remove")));
  const leave = () => guarded(async () => {
    if (!(await confirmModal("Leave your computers?", "This computer stops syncing with the others, and they're told. Its apps stay here. To sync again, add it with a new code shown on one of them.", "Leave", "danger"))) return;
    const r = await api("POST", "/api/sync/leave");
    toast(r.told ? "Left. The others hear of it from each other." : "Left, but none of your other computers could be told just now: remove this one on them.", r.told ? "ok" : "warn", 6000);
  });
  return h("div", { class: "section", "data-section": "sync" }, h("h3", {}, "Your other computers"),
    h("div", { class: "small muted" }, "Keep your apps and their changes the same on all your computers. They sync with each other directly, through Tor, whenever they're on: no server, no account, and only computers you add can find each other. What's installed stays each computer's own choice."),
    sy.available === false ? h("div", { class: "warnbox small" }, "This copy of DA Vibe Manager has no Tor, so it can't sync. The AppImage has it built in.") : null,
    removedEl,
    ...rows,
    pairingEl,
    sy.available === false || live ? null : h("div", { class: "actions" },
      h("button", { class: "small primary", onclick: () => guarded(() => api("POST", "/api/sync/pair")) }, members.length ? "Add another computer" : "Add a computer"),
      h("button", { class: "small", onclick: joinWithCode }, "I have a code"),
      members.length ? h("button", { class: "small ghost", onclick: () => guarded(() => api("POST", "/api/sync/now")) }, "Sync now") : null,
      members.length ? h("button", { class: "small ghost danger", onclick: leave }, "Leave") : null),
    sy.available === false ? null : h("div", { class: "field" }, h("span", {}, "This computer's name"),
      h("div", { class: "row" }, name, h("button", { class: "small", onclick: () => guarded(() => api("POST", "/api/sync/name", { name: name.value })) }, "Save")),
      h("span", { class: "small muted" }, "What your other computers call this one.")));
}

function joinWithCode() {
  const input = h("input", { type: "text", inputmode: "numeric", autocomplete: "off", placeholder: "1234 5678 9012 3456", class: "pair-input" });
  const check = h("input", { type: "checkbox" });
  // a code that's wrong keeps the box open, to put right
  const go = async () => {
    try { await api("POST", "/api/sync/join", { code: input.value, check: check.checked }); return false; } catch (e) { toast(e.message, "error"); return true; }
  };
  const m = modal({ guard: true, title: "Add this computer to your others",
    body: h("div", {}, h("p", {}, "On one of your other computers: Settings → Your other computers → Add a computer. Type the code it shows:"), input,
      h("p", { class: "small muted" }, "The other computer can be off just now: this one keeps looking for it until it's on."),
      h("label", { class: "radio" }, check, h("div", {}, h("div", { class: "small" }, "I can see the other computer's screen too: check the numbers on both"),
        h("div", { class: "small muted" }, "Then both say whether they show the same numbers before this one is added.")))),
    buttons: [{ label: "Cancel" }, { label: "Add", kind: "primary", onClick: go }] });
  input.addEventListener("keydown", async (e) => { if (e.key === "Enter" && !(await go())) m.close(); });
  setTimeout(() => input.focus(), 50);
}

// what the assistant is told about this computer in every chat, each part with exactly what it says
function aboutSettings(s, save) {
  const on = new Set(s.share_about || []);
  const part = (key, label, desc) => {
    const shows = h("pre", { class: "about-preview small" }, "…");
    api("GET", `/api/about-computer?parts=${key}`).then((r) => { shows.textContent = r.text || "(nothing found)"; })
      .catch((e) => { shows.textContent = e.message; });
    return h("label", { class: "radio" },
      h("input", { type: "checkbox", checked: on.has(key), onchange: (e) => {
        if (e.target.checked) on.add(key); else on.delete(key);
        save({ share_about: [...on] }, e.target.checked ? "It gets this in your next message." : "It won't get this in new chats.");
      } }),
      h("div", {}, h("div", {}, label), h("div", { class: "small muted" }, desc), shows));
  };
  return h("div", { class: "section" }, h("h3", {}, "What the assistant always knows"),
    h("div", { class: "small muted" }, "So it needn't ask in every chat. This app reads it from your computer and sends it with your first message in each chat; nothing else of yours goes with it, and it's never used in a web search."),
    part("system", "Your system", "Which Linux and version, your desktop, and the app formats you can use."),
    part("hardware", "Your hardware", "Processor, memory and graphics."));
}

// Settings → TEE models, under "Name the provider behind each TEE reply" (llm/tee.py served_by): what it does, and
// whom it tells (SealedLore's TEE_UPSTREAMS_NOTE)
const TEE_UPSTREAMS_NOTE = "Most TEE models are attested as RedPill's gateway, which passes each request on to the provider that runs the model. With this on, after a TEE reply checks out the app asks RedPill which provider that was (Phala, Fortanix, NEAR AI, 0G, Tinfoil…) and shows it beside the reply's mark in Sandbox activity. This connects to api.redpill.ai directly, not through NanoGPT, so RedPill sees this computer's internet address and that one of its models was used around then. Only the session's id is sent, never your messages or your key. It is one small download a model an hour, and never for models Chutes serves, whose records are megabytes each. What it names is RedPill's word, matched to the receipt the attested gateway signed.";

// the assistant's usual models on its provider's service (config.MODEL_PRESETS), by what its addresses say it is
function assistantPresets(st, asst) {
  if (!asst) return [];
  const service = asst.service ?? serviceOf(asst);
  return (st.presets?.models || []).filter((x) => x.service === service);
}

// where the assistant's Claude Code compacts the conversation (config.CONTEXTS), and a model of its
// that holds less than that, once the provider's list says
const CONTEXTS = [[200000, "200K"], [400000, "400K"], [1000000, "1M"]];
function contextRow(s, nano, save) {
  const warn = h("div", { class: "warnbox small hidden" });
  const used = [s.builder_model, s.builder_small_model].filter(Boolean);
  if (nano?.base_url) api("GET", `/api/models?provider=${encodeURIComponent(nano.name)}`).then((r) => {
    const least = (r.models || []).filter((m) => used.includes(m.id) && m.context).reduce((n, m) => Math.min(n, m.context), Infinity);
    if (least < s.builder_context) {
      warn.textContent = `${least < 1e6 ? Math.round(least / 1000) + "K" : "1M"} is all this model holds: its requests would fail before the conversation is compacted. Choose a smaller size.`;
      warn.classList.remove("hidden");
    }
  }).catch(() => {});
  return h("div", {},
    h("div", { class: "row small" }, "Compact the conversation at:",
      h("select", { onchange: (e) => save({ builder_context: Number(e.target.value) }, "Saved: the assistant compacts there from its next message.") },
        CONTEXTS.map(([v, l]) => h("option", { value: String(v), selected: s.builder_context === v }, l + " tokens")))),
    h("div", { class: "small muted" }, "When a conversation grows this long, the assistant summarises it and goes on. Every message sends it the whole conversation so far, so a bigger size remembers more but costs more each time, on a model paid per use, and is slower."),
    warn);
}

// ---- Settings → AI providers: a list with Add buttons (DA Toolkit's providersPane), built from the server's table
// (config.PROVIDER_PRESETS). A provider is recognised from its addresses, not from the button that added it
// (config.service_of): these mirror config.py, and tests/test_web.py holds each to it.

// an address's host as a request reaches it: lowercased, a trailing dot gone (config._host_of)
function hostOf(u) {
  try { return new URL(String(u ?? "").trim()).hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, ""); } catch { return ""; }
}
const underDomain = (host, domain) => host === domain || host.endsWith("." + domain);
// the end-to-end encrypted protocol a chat address must be spoken in, by its field or else its host: when in doubt,
// sealed (config.sealed_service)
function sealedService(u, api = "auto") {
  if (api === "tinfoil") return "tinfoil";
  return underDomain(hostOf(u), "tinfoil.sh") ? "tinfoil" : "";
}
// which service a provider is, as its addresses say (config.service_of)
function serviceOf(p) {
  const sealed = sealedService(p.base_url, p.chat_api);
  if (sealed) return sealed;
  const hosts = [p.base_url, p.builder_url].filter(Boolean).map(hostOf);
  if (hosts.some((x) => underDomain(x, "nano-gpt.com"))) return "nanogpt";
  if (hosts.some((x) => underDomain(x, "chutes.ai") || underDomain(x, "chutes.dev"))) return "chutes";
  if (hosts.some((x) => underDomain(x, "anthropic.com"))) return "anthropic";
  return "";
}
const SERVICE_LABEL = { nanogpt: "NanoGPT", anthropic: "Anthropic", tinfoil: "Tinfoil", chutes: "Chutes" };
// where an address sends what is sent to it, as netpolicy.origin writes it ("https://host:443"); "" for none
function originOf(u) {
  try {
    const x = new URL(String(u ?? "").trim());
    if (!/^https?:$/.test(x.protocol) || !x.hostname) return "";
    return `${x.protocol}//${x.hostname.toLowerCase()}:${x.port || (x.protocol === "https:" ? "443" : "80")}`;
  } catch { return ""; }
}
// the origins a provider's key would go to (Provider.origins)
const originsOf = (p) => [...new Set([p.base_url, p.builder_url].filter(Boolean).map(originOf).filter(Boolean))].sort();
// whether a key entered for `keyFor` may go to `where`: one of those, or for a key entered for one of Chutes' own
// hosts, any of them (config.key_reaches)
function keyReaches(keyFor, where, chutes = []) {
  if (keyFor == null) return true;
  return keyFor.includes(where) || (chutes.includes(where) && keyFor.some((o) => chutes.includes(o)));
}
// an address as it may be shown (netpolicy.shown): all it has up to the last "@" before its path is "…@"
const shownAddress = (u) => String(u ?? "").replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/?#]*@/i, "$1…@");
const shownOrigin = (o) => String(o || "").replace(/^(https:\/\/.*):443$|^(http:\/\/.*):80$/, "$1$2");
// this computer itself (netpolicy.is_loopback_host): what goes there over plain http never leaves it
function isLoopbackHost(host) {
  host = String(host || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (/\.$/.test(host) && /^[\d.]+$/.test(host.slice(0, -1))) return false;      // "127.0.0.1." is a name
  host = host.replace(/\.$/, "");
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)) return true;
  return host === "::1" || /^::ffff:127\./.test(host) || /^::ffff:7f[0-9a-f]{2}:/.test(host);
}
// plain http to another machine on the local network (netpolicy.in_the_clear): a key sent there can be read by anyone
// on that network, so it is asked about first, No the default
function inTheClear(u) {
  try {
    const x = new URL(String(u ?? "").trim());
    return x.protocol === "http:" && isLocalHost(x.hostname) && !isLoopbackHost(x.hostname);
  } catch { return false; }
}

// A saved key goes only where it was entered for (models.key_problem_for): an address changed without a new one
// asks first whether to use it there, No the default. A No is kept for those addresses (key_declined) and not asked
// again at each save, only by Save & test or Ask again (the cross-app standard, Nov 2026).
function askUseSaved(where) {
  return new Promise((resolve) => {
    let yes = false;
    const { box } = modal({
      title: `Use the saved API key with ${where}?`,
      body: h("div", {}, h("p", {}, `The API key saved here was entered for another address. Sent to ${where}, it goes, with everything sent with it, to whoever answers there.`),
        h("p", {}, `No keeps it for the address it was entered for, and it isn't sent to ${where}: type the key again for it, or put the address back.`)),
      buttons: [{ label: "No" }, { label: `Use it with ${where}`, kind: "danger", onClick: () => { yes = true; } }],
      onClose: () => resolve(yes),
    });
    setTimeout(() => box.querySelector(".buttons button")?.focus(), 40);
  });
}
// a key about to go over plain http to another machine is asked about first: No, the default, saves nothing
function askInTheClear(where) {
  return new Promise((resolve) => {
    let yes = false;
    const { box } = modal({
      title: `Send the API key unencrypted to ${where}?`,
      body: h("div", {}, h("p", {}, `${where} is reached over plain http, so the API key, and everything sent with it, would cross your network unencrypted: anyone on that network can read it (a café's or a hotel's Wi-Fi too).`),
        h("p", {}, "No saves nothing: use the server's https:// address, or leave the key empty if it needs none.")),
      buttons: [{ label: "No" }, { label: "Send it unencrypted", kind: "danger", onClick: () => { yes = true; } }],
      onClose: () => resolve(yes),
    });
    setTimeout(() => box.querySelector(".buttons button")?.focus(), 40);
  });
}

// what a provider is, as its row and its form say it
function providerKind(p) {
  const service = p.service ?? serviceOf(p);
  if (SERVICE_LABEL[service]) return SERVICE_LABEL[service];
  return p.base_url && p.builder_url ? "OpenAI- and Anthropic-compatible" : p.builder_url ? "Anthropic-compatible" : "OpenAI-compatible";
}

function providersSettings(st) {
  const provs = st.config.providers;
  const presets = st.presets?.providers || [];
  const assistant = st.config.settings.builder_provider;
  const taken = (name) => provs.some((p) => p.name === name);
  const fresh = (name) => { let n = name, i = 2; while (taken(n)) n = `${name} ${i++}`; return n; };
  const list = h("div", { class: "list" }, provs.length ? provs.map((p) => h("div", { class: "list-item" },
    h("div", { class: "grow" }, h("b", {}, p.name), " ", p.name === providerKind(p) ? null : h("span", { class: "chip" }, providerKind(p)),
      p.name === assistant ? h("span", { class: "small muted" }, " · the assistant's") : null,
      // shown without a password written into it, as everywhere an address is shown (until Nov 2026 the list showed it)
      h("div", { class: "small muted mono" }, [p.base_url, p.builder_url].filter((u, i, all) => u && all.indexOf(u) === i).map(shownAddress).join("  ·  ")),
      p.key_held ? h("div", { class: "warnbox small" }, p.key_held) : null),
    h("span", { class: "small " + (p.has_key && !p.key_held ? "" : "muted") }, p.key_held ? "key held back" : p.has_key ? "key in keyring" : "no key"),
    h("button", { class: "small", onclick: () => providerDialog(p) }, "Edit"),
    h("button", { class: "small danger", onclick: () => guarded(async () => {
      const after = removalWords(st, p);
      if (!(await confirmModal("Remove this provider?", h("div", {}, h("p", {}, `${p.name} and its API key are removed from this app (and from your keyring).`),
        ...after.map((t) => h("p", { class: "small" }, t))), "Remove", "danger"))) return;
      await api("DELETE", `/api/providers/${encodeURIComponent(p.name)}`);
      toast([`${p.name} removed.`, ...after].join(" "), after.length ? "info" : "ok", after.length ? 12000 : 2500);
    }) }, "Remove"))) : h("div", { class: "muted small" }, "None yet."));
  return h("div", { class: "section", id: "settings-providers" }, h("h3", {}, "AI providers"),
    h("div", { class: "small muted" }, "Where the assistant and the reviewer run. Add as many as you like: each key stays in your keyring, and goes only to the address it was entered for."),
    list,
    h("div", { class: "row" }, presets.map((x) => h("button", { class: x.primary ? "small primary" : "small", title: x.note,
      onclick: () => providerDialog({ ...x, name: x.name ? fresh(x.name) : "", _new: true, _preset: x }) }, x.label))));
}

// What removing provider `p` changes beyond it, as models.delete_provider does it: the assistant's provider goes to
// the next one with an address, its models as they are; a reviewer or vision helper named on it is cleared. Said
// before and after (until Nov 2026 nothing said it: the assistant went on on another provider, with a model chosen
// for this one).
function removalWords(st, p) {
  const s = st.config.settings, out = [];
  if (s.builder_provider === p.name) {
    const next = st.config.providers.find((x) => x.name !== p.name && (x.builder_url || x.base_url));
    out.push(next ? `The assistant runs on ${next.name} then, still asking for ${s.builder_model || "its model"}: choose one of ${next.name}'s models in Settings → The assistant.`
      : "The assistant then has no provider, and can't start until you add one.");
  }
  if ((s.review_model || "").startsWith(`${p.name}|`)) out.push("Second opinions have no reviewer then, until you choose one.");
  if ((s.builder_vision_model || "").startsWith(`${p.name}|`)) out.push("Nothing describes pictures to the assistant then, until you choose a model for it.");
  return out;
}

function providerDialog(p) {
  const chutes = S.state.presets?.chutes_key_origins || [];
  const preset = p._preset || {};
  const name = h("input", { type: "text", value: p.name || "", placeholder: "A name you'll recognise" });
  const base = h("input", { type: "text", class: "mono", value: p.base_url || "", placeholder: "https://… (empty if it has none)" });
  const builder = h("input", { type: "text", class: "mono", value: p.builder_url || "", placeholder: "https://… (empty if it has none)" });
  const auth = h("select", {}, [["bearer", "Authorization: Bearer (most services)"], ["x-api-key", "x-api-key (Anthropic's own)"]]
    .map(([v, l]) => h("option", { value: v, selected: (p.builder_auth || "bearer") === v }, l)));
  const key = h("input", { type: "password", autocomplete: "off",
    placeholder: p.has_key ? "Stored in your keyring: leave empty to keep it" : "Paste its API key (kept in your keyring)" });
  const known = h("div", { class: "small muted" });
  const held = h("div", { class: "small" });
  const status = h("div", { class: "small muted" });
  const current = () => ({ name: name.value.trim(), base_url: base.value.trim(), builder_url: builder.value.trim(),
    builder_auth: auth.value, chat_api: p.chat_api || "auto" });
  // what the addresses typed are, as the app will read them: a Tinfoil or Chutes address is theirs, whatever added it
  const showKnown = () => {
    const now = current(), service = serviceOf(now);
    known.textContent = service === "tinfoil" ? "Recognised as Tinfoil: every request to it must be sealed end to end."
      : service === "chutes" ? "Recognised as Chutes: its -TEE models are always sealed end to end; its others are sent as any provider's."
        : SERVICE_LABEL[service] ? `Recognised as ${SERVICE_LABEL[service]}.` : "";
  };
  const showHeld = () => {
    const now = current(), here = originsOf(now);
    const away = here.filter((o) => !keyReaches(p.key_for, o, chutes));
    const clear = [now.base_url, now.builder_url].find(inTheClear);
    const parts = [];
    if (!p._new && p.has_key && away.length) {
      parts.push(`The saved API key is for ${(p.key_for || []).map(shownOrigin).join(", ") || "no address"}, and isn't sent to ${away.map(shownOrigin).join(", ")}. Type the key again above for this address, or `,
        h("button", { type: "button", class: "small", onclick: () => guarded(async () => { await save(true); toast("Saved.", "ok", 2000); }) }, "Ask again"), ".");
    } else if (!p._new && p.has_key && clear && !p.key_over_http) {
      parts.push(p.key_held || `The saved API key isn't sent to ${hostOf(clear)}: that's plain http to another machine.`, " ",
        h("button", { type: "button", class: "small", onclick: () => guarded(async () => { await save(true); toast("Saved.", "ok", 2000); }) }, "Send it unencrypted…"));
    } else if (p.key_held) parts.push(p.key_held);
    held.replaceChildren(...parts);
  };
  for (const el of [base, builder]) el.addEventListener("input", () => { showKnown(); showHeld(); });
  // `ask`: Save & test and Ask again send the key at once, so they ask even where a No was kept
  const save = async (ask = false) => {
    const provider = current();
    const body = { provider, api_key: key.value.trim() || null, original_name: p._new ? null : p.name, new: !!p._new };
    const here = originsOf(provider);
    const away = here.filter((o) => !keyReaches(p.key_for, o, chutes));
    if (!p._new && p.has_key && !body.api_key && away.length && (ask || away.some((o) => !(p.key_declined || []).includes(o)))) {
      provider.use_saved_key = await askUseSaved(away.map(shownOrigin).join(", "));
    }
    const keyFor = body.api_key || provider.use_saved_key ? here : p.key_for;
    const sends = !!body.api_key || (!!p.has_key && here.every((o) => keyReaches(keyFor, o, chutes)));
    const clear = [provider.base_url, provider.builder_url].find(inTheClear);
    const agreed = p.key_over_http && originsOf(p).join(" ") === here.join(" ");
    if (sends && clear && (body.api_key || !agreed)) {
      if (!(await askInTheClear(hostOf(clear)))) {
        status.textContent = `Not saved: the key would go unencrypted to ${hostOf(clear)}.`;
        throw new Error(`Not saved: the API key would cross the network unencrypted to ${hostOf(clear)}. Use its https:// address, leave the key empty if it needs none, or save again and choose to send it.`);
      }
      provider.key_over_http = true;
    }
    await api("POST", "/api/providers", body);
    p = { ...p, ...provider, _new: false, has_key: p.has_key || !!body.api_key, key_for: keyFor,
      key_declined: provider.use_saved_key === false ? [...new Set([...(p.key_declined || []), ...away])] : provider.use_saved_key || body.api_key ? [] : p.key_declined,
      key_over_http: !!provider.key_over_http || agreed, key_held: "" };
    key.value = "";
    showHeld();
    form?.saved();                    // saved: closing it now discards nothing
    return provider.name;
  };
  showKnown();
  showHeld();
  const note = preset.note || "";
  const link = preset.key_link ? h("a", { href: preset.key_link, target: "_blank", rel: "noopener noreferrer" }, "Get a key") : null;
  const form = modal({ guard: true, title: p._new ? (preset.label || "Add a provider") : `Edit ${p.name}`,
    body: h("div", {},
      note ? h("p", { class: "small muted" }, note) : null,
      h("div", { class: "field" }, h("span", {}, "Name"), name),
      h("div", { class: "field" }, h("span", {}, "Chat address (OpenAI-compatible): for second opinions, the vision helper, and the assistant's models other than Claude"), base),
      h("div", { class: "field" }, h("span", {}, "The assistant's address (Anthropic's Messages API): its Claude models, and any model when there's no chat address, passed on as they are"), builder),
      h("div", { class: "field" }, h("span", {}, "Its key goes in"), auth),
      h("div", { class: "field" }, h("span", {}, "API key"), key, link ? h("div", { class: "small" }, link) : null),
      known, held, status),
    buttons: [{ label: "Cancel" },
      { label: "Save & test", onClick: async () => {
        const n = await save(true);
        if (!p.base_url) {
          // the model list comes from the chat address: Anthropic's own, here, has none
          status.textContent = "Saved. It has no chat address, so there's no model list to test it with: the assistant's next message will.";
          return true;
        }
        status.textContent = "Testing…";
        try {
          const got = (await api("GET", `/api/models?provider=${encodeURIComponent(n)}&refresh=true`)).models || [];
          // a list with nothing in it: no model can be chosen there (until Nov 2026 it read "✓ Connected: 0 models")
          status.textContent = got.length ? `✓ Connected: ${got.length} models available.`
            : "⚠ Connected, but it lists no models, so none can be chosen from it: check the address and the key.";
        } catch (e) { status.textContent = `✗ ${e.message}`; }
        return true;                    // left open, to read what the test found
      } },
      { label: "Save", kind: "primary", onClick: async () => { await save(); toast(`${p.name} saved.`, "ok", 2500); } }] });
}

// A model on any of the user's providers with a chat address: the provider chosen first where there are several
// (the reviewer and the vision helper name theirs: "provider|model")
function pickProviderModel(title, current, onPick, floor = "") {
  const provs = S.state.config.providers.filter((p) => p.base_url);
  if (!provs.length) { toast("Add a provider with a chat address first (Settings → AI providers).", "error"); return; }
  if (provs.length === 1) { pickModel(title, provs[0].name, (id) => onPick(provs[0].name, id), floor); return; }
  const want = provs.find((p) => p.name === current) || provs[0];
  modal({ title, body: h("div", { class: "list" }, provs.map((p) => h("div", { class: "list-item", style: "cursor:pointer",
      onclick: () => { $("#modal-root").lastElementChild?._close?.(); pickModel(title, p.name, (id) => onPick(p.name, id), floor); } },
    h("div", { class: "grow" }, h("b", {}, p.name), " ", h("span", { class: "chip" }, providerKind(p))),
    p === want ? h("span", { class: "small muted" }, "now") : null))), buttons: [{ label: "Cancel" }] });
}

function settingsPanel() {
  const st = S.state, s = st.config.settings;
  const save = (body, msg = "Saved.") => guarded(async () => { await api("POST", "/api/settings", body); toast(msg, "ok", 2000); });
  const radio = (name, value, current, label, desc, onpick) => h("label", { class: "radio" },
    h("input", { type: "radio", name, value, checked: current === value, onchange: onpick }), h("div", {}, h("div", {}, label), desc ? h("div", { class: "small muted" }, desc) : null));
  // the assistant's provider (Settings → AI providers), and one of NanoGPT's for the private reviewer it offers
  const asst = st.config.providers.find((p) => p.name === s.builder_provider) || null;
  const nano = st.config.providers.find((p) => (p.service ?? serviceOf(p)) === "nanogpt" && p.base_url) || null;
  const model = h("input", { type: "text", class: "mono", value: s.builder_model });
  const small = h("input", { type: "text", class: "mono", value: s.builder_small_model, placeholder: "empty = the same model" });
  const vision = h("input", { type: "text", class: "mono", value: s.builder_vision_model, placeholder: "for models that can't see images" });
  // private only when what the assistant is given goes nowhere else in the clear (quick tasks, pictures); a setting
  // that names its provider ("provider|model") is judged by its model
  const bare = (m) => String(m || "").includes("|") ? String(m).split("|").slice(1).join("|") : String(m || "");
  const isPrivate = (m) => /^\s*private\//i.test(bare(m));
  const allPrivate = isPrivate(s.builder_model) && [s.builder_small_model, s.builder_vision_model].every((m) => !m || isPrivate(m));
  const presets = assistantPresets(st, asst);
  const preset = presets.find((x) => x.settings.builder_model === s.builder_model && (!x.sealed || allPrivate))?.id || "custom";
  const floor = helperFloor(st);       // the quick-task, picture and reviewer models are at its level or higher
  const pickInto = (input, title, keep = "") => asst?.base_url ? h("button", { class: "small", onclick: () => pickModel(title, asst.name, async (id) => { input.value = id; }, keep) }, "Choose…") : null;
  const pickVision = h("button", { class: "small", onclick: () => pickProviderModel("Vision helper", bare(s.builder_vision_model) ? (s.builder_vision_model.split("|")[0] || asst?.name) : asst?.name,
    async (prov, id) => { vision.value = prov === asst?.name ? id : `${prov}|${id}`; }, floor) }, "Choose…");
  const customBox = h("div", { class: preset === "custom" ? "" : "hidden" },
    h("div", { class: "field" }, h("span", {}, "Model"), h("div", { class: "row" }, model, pickInto(model, "The assistant's model"))),
    h("div", { class: "field" }, h("span", {}, "For quick background tasks"), h("div", { class: "row" }, small, pickInto(small, "Quick tasks", floor))),
    h("div", { class: "field" }, h("span", {}, "Describes images to models that can't see (on any of your providers)"), h("div", { class: "row" }, vision, pickVision)),
    h("button", { class: "small", onclick: () => save({ builder_model: model.value.trim(), builder_small_model: small.value.trim(), builder_vision_model: vision.value.trim() }) }, "Save"));
  const [reviewProv, reviewer] = s.review_model && s.review_model.includes("|") ? [s.review_model.split("|")[0], bare(s.review_model)] : ["", ""];
  const usable = st.config.providers.filter((p) => p.base_url || p.builder_url);
  const timeout = h("input", { type: "number", min: 5, max: 1800, value: s.command_timeout, style: "width:90px" });
  const mem = h("input", { type: "text", value: s.container_memory, style: "width:80px" });
  const cpus = h("input", { type: "text", value: s.container_cpus, style: "width:60px" });
  const dir = h("input", { type: "text", value: s.install_dir });
  return [
    h("div", { class: "section" }, h("h3", {}, "When the assistant runs something on your computer"),
      h("div", { class: "small muted" }, "It always asks first, and nothing runs until you click Run. Then, what it printed:"),
      radio("out", "review", s.output_mode, "Show it to me first (recommended)", "You read it and send it, or keep it private.", () => save({ output_mode: "review" })),
      radio("out", "auto", s.output_mode, "Send it straight away", "Passwords and keys are blanked out first, and anything that looks private still waits for you. You can always see what was sent.", () => save({ output_mode: "auto" })),
      h("div", { class: "row small" }, "Stop a command after", timeout, "seconds",
        h("button", { class: "small", onclick: () => save({ command_timeout: Number(timeout.value) }) }, "Save"))),
    aboutSettings(s, save),
    h("div", { class: "section" }, h("h3", {}, "Second opinions"),
      h("div", { class: "small muted" }, "A separate AI, outside the sandbox, reads the commands the assistant wants to run on your computer, before you decide."),
      radio("so", "changes", s.second_opinion, "On anything that changes your computer", null, () => save({ second_opinion: "changes" })),
      radio("so", "all", s.second_opinion, "On every command", null, () => save({ second_opinion: "all" })),
      radio("so", "off", s.second_opinion, "Only when I ask", null, () => save({ second_opinion: "off" })),
      isPrivate(s.builder_model) && !isPrivate(reviewer) ? h("div", { class: "warnbox small" },
        reviewer ? `The assistant is private, but the reviewer, ${reviewer}, isn't: the commands it would read come from your private chats, so second opinions aren't asked for until it's private too. `
          : "The assistant is private, and there's no reviewer: a private one gives second opinions without anything leaving the seal. ",
        nano ? h("button", { class: "small", onclick: () => save({ review_model: `${nano.name}|private/glm-5-3` }, "Second opinions are private too now.") }, "Make them private too") : null) : null,
      h("div", { class: "row small" }, "Reviewer: ", h("span", { class: "mono" }, reviewer || "not set"), reviewProv ? h("span", { class: "muted" }, `on ${reviewProv}`) : null,
        isPrivate(reviewer) ? h("span", { class: "chip private" }, "private") : null,
        st.config.providers.some((p) => p.base_url) ? h("button", { class: "small", onclick: () => pickProviderModel("Reviewer", reviewProv,
          (prov, id) => api("POST", "/api/settings", { review_model: `${prov}|${id}` }), floor) }, "Change") : null)),
    providersSettings(st),
    h("div", { class: "section" }, h("h3", {}, "The assistant"),
      h("div", { class: "small muted" }, asst ? `The AI you talk to. It works in its sandbox, through ${asst.name}. ${presets.length ? "These are the usual choices; any of its models works (Something else)." : "Choose its model (Something else)."}`
        : "The AI you talk to. Add a provider above first."),
      st.assistant?.privacy ? h("div", { class: "row small", title: st.assistant.privacy.note || null }, "How private it is now:",
        h("span", { class: st.assistant.privacy.level === "highest" ? "chip private" : st.assistant.privacy.level === "partial" ? "chip warn" : "chip" },
          st.assistant.privacy.level_words), st.assistant.privacy.label ? h("span", { class: "muted" }, st.assistant.privacy.label) : null) : null,
      usable.length > 1 ? h("div", { class: "row small" }, "Runs on:",
        h("select", { onchange: (e) => save({ builder_provider: e.target.value }, `The assistant now runs on ${e.target.value}. Check its model below.`) },
          usable.map((p) => h("option", { value: p.name, selected: p.name === s.builder_provider }, p.name === providerKind(p) ? p.name : `${p.name} (${providerKind(p)})`)))) : null,
      ...presets.map((x) => radio("am", x.id, preset, x.label, x.note,
        () => save({ ...x.settings, ...(x.review_model && asst?.base_url ? { review_model: `${asst.name}|${x.review_model}` } : {}) },
          `The assistant now uses ${x.label}${x.sealed ? ", sealed end to end" : ""}.`))),
      // chosen before the preset had a private model that sees (0.1.0b8): picking it again does nothing, it's already picked
      preset === "private" && !s.builder_vision_model ? h("div", { class: "warnbox small" },
        "Nothing describes its screenshots to it, so it can't see them: you chose it before there was a private model that sees. ",
        h("button", { class: "small", onclick: () => save({ builder_vision_model: "private/deepseek-v4-1-flash-1214" }, "Private DeepSeek V4.1 Flash describes its screenshots now, sealed the same way.") },
          "Have private DeepSeek V4.1 Flash describe them")) : null,
      radio("am", "custom", preset, "Something else", null, () => { customBox.classList.remove("hidden"); }),
      customBox,
      // one setting for every model: each is sent the nearest it takes, Claude Code in the sandbox too
      h("div", { class: "row small" }, "How hard it thinks:",
        h("select", { onchange: (e) => save({ builder_reasoning: e.target.value }) },
          ["low", "medium", "high", "max"].map((v) => h("option", { value: v, selected: s.builder_reasoning === v },
            { low: "Low (fastest, cheapest)", medium: "Medium (the default)", high: "High (slower, costs more)", max: "Max (slowest, costs most)" }[v]))),
        h("span", { class: "muted" }, "Models that offer fewer levels get the nearest one.")),
      contextRow(s, asst, save),
      asst?.base_url && (asst.service ?? serviceOf(asst)) === "nanogpt" && routable(s.builder_model) ? routeRow(s.builder_model) : null,
      asst?.base_url && (asst.service ?? serviceOf(asst)) === "nanogpt" && s.builder_small_model && s.builder_small_model !== s.builder_model && routable(s.builder_small_model)
        ? routeRow(s.builder_small_model) : null,
      h("div", { class: "warnbox" }, h("b", {}, "Mind the cost. "), COST_NOTE),
      h("div", { class: "small muted" }, "Its API key: AI providers, above.")),
    h("div", { class: "section" }, h("h3", {}, "TEE models"),
      h("div", { class: "small muted" }, "NanoGPT's TEE/ models are attested before anything is sent to them, and ☰ → Sandbox activity marks each reply with what its check found."),
      // off by default, and said plainly (SealedLore's, the author's, Nov 11 2026): the one call that goes to RedPill
      // directly, not through NanoGPT
      h("label", { class: "radio" }, h("input", { type: "checkbox", checked: !!s.tee_name_upstreams,
        onchange: (e) => save({ tee_name_upstreams: e.target.checked }, e.target.checked
          ? "TEE replies name the provider that ran them, from the next one." : "Nothing is asked of api.redpill.ai now.") }),
        h("div", {}, h("div", {}, "Name the provider behind each TEE reply"), h("div", { class: "small muted" }, TEE_UPSTREAMS_NOTE)))),
    h("div", { class: "section" }, h("h3", {}, "Web searches"),
      h("label", { class: "radio" }, h("input", { type: "checkbox", checked: s.web_search !== false, onchange: (e) => save({ web_search: e.target.checked }) }),
        h("div", {}, h("div", {}, "Let the assistant search the web"), h("div", { class: "small muted" },
          "To learn how to do things and find what's already been built, for example a version of an app that already has the feature you want. It searches with what's in its sandbox only: the app refuses any search with something from your computer in it. NanoGPT charges a little per search."))),
      radio("search", "best", s.search_zero_retention ? "zero" : "best", "Best results",
        "Perplexity to learn things, Kagi to find official sites (or others you choose below). Not zero data retention: NanoGPT and the provider read each search, and what the provider keeps is up to its own policy.",
        () => save({ search_zero_retention: false }, "Searches use the providers below.")),
      radio("search", "zero", s.search_zero_retention ? "zero" : "best", "Keep nothing: Linkup only",
        "Linkup keeps nothing it's sent (zero data retention), and no search goes anywhere else, even when Linkup fails. It finds less than Perplexity and Kagi. NanoGPT and Linkup still read each search: no search is end-to-end encrypted.",
        () => save({ search_zero_retention: true }, "Searches now use Linkup only, which keeps nothing.")),
      s.search_zero_retention ? null : h("div", { class: "row small" }, "To learn things:", searchSelect("search_provider", s.search_provider)),
      s.search_zero_retention ? null : h("div", { class: "row small" }, "To find official sites:", searchSelect("search_links_provider", s.search_links_provider)),
      isPrivate(s.builder_model) && s.web_search !== false && !s.search_zero_retention ? h("div", { class: "warnbox small" },
        h("b", {}, "Your assistant is private; its searches aren't. "),
        "Each search goes to NanoGPT and the search provider in the clear (only what's in the sandbox, never anything from your computer), and Perplexity and Kagi aren't zero data retention. Choose Keep nothing to search with Linkup, which keeps nothing.") : null),
    appsSettings(s, save),
    backupSettings(s, save),
    syncSettings(),
    h("div", { class: "section" }, h("h3", {}, "This app"),
      h("div", { class: "row small" }, "Colours:",
        h("select", { onchange: (e) => { applyTheme(e.target.value); save({ theme: e.target.value }, "Saved."); } },
          [["dark", "Dark"], ["light", "Light"], ["system", "Match my system"]].map(([v, label]) => h("option", { value: v, selected: (s.theme || "dark") === v }, label)))),
      h("label", { class: "radio" }, h("input", { type: "checkbox", checked: st.autostart, onchange: (e) => save({ autostart: e.target.checked }, e.target.checked ? "It will start with your computer, in the tray." : "It won't start by itself.") }),
        h("div", {}, "Start with my computer (in the tray)")),
      h("label", { class: "radio" }, h("input", { type: "checkbox", checked: s.ui_mode === "browser",
        onchange: (e) => save({ ui_mode: e.target.checked ? "browser" : "window" }, "Saved: it applies from the next start.") }),
        h("div", {}, h("div", {}, "Open in my web browser instead of the app window"),
          h("div", { class: "small muted" }, "From the next start. The app window needs WebKitGTK; the browser works anywhere, and everything still stays on this computer. Starting it with --window or --browser overrides this once."))),
      h("div", { class: "field" }, h("span", {}, "Install apps it builds to"), h("div", { class: "row" }, dir, h("button", { class: "small", onclick: () => save({ install_dir: dir.value.trim() }) }, "Save")))),
    h("div", { class: "section", id: "settings-sandbox" }, h("h3", {}, "The sandbox"),
      h("div", { class: "row small" }, "Memory", mem, "CPUs", cpus, h("button", { class: "small", onclick: () => guarded(async () => {
        const out = await api("POST", "/api/settings", { container_memory: mem.value.trim(), container_cpus: cpus.value.trim() });
        toast(out.limits === "now" ? "Saved: the sandbox has them now." : "Saved: the sandbox gets them when it next starts.", "ok", 3000); }) }, "Save")),
      h("p", { class: "small muted" }, "Resetting starts the sandbox afresh, clearing out what has built up in it: its downloads, installed tools and builds are deleted, and fetched or made again as they're needed, so things take longer for a while. The assistant remembers your chats, and your apps, their changes, the builds you have and your backups aren't touched. Only work the assistant hasn't delivered yet is lost."),
      h("button", { class: "small danger", onclick: () => guarded(async () => {
        if (!(await confirmModal("Reset the sandbox?", "Its downloads, tools and builds are deleted, and come back as they're needed. The assistant remembers your chats and carries on. Work it hasn't delivered yet is lost. Your apps and backups aren't touched.", "Reset", "danger"))) return;
        await api("POST", "/api/workspace/reset"); toast("The sandbox is starting afresh.", "ok"); }) }, "Reset the sandbox…"),
      imageSourceSettings(s, save, radio),
      removalSettings(st.removal || {}, st.workspace || {})),
    h("div", { class: "small muted", style: "text-align:center" }, `${st.computer.os} · ${st.computer.desktop}`),
  ];
}

// where the sandbox's packages come from when Ubuntu's snapshot server is unavailable
function imageSourceSettings(s, save, radio) {
  const mirror = h("input", { type: "text", class: "mono", value: s.image_mirror || "", placeholder: "https://mirror.example.com/ubuntu/" });
  const pick = (v) => save({ image_fallback: v }, "Saved.");
  return h("div", {}, h("h4", {}, "If Ubuntu's snapshot server is unavailable"),
    h("div", { class: "small muted" }, "The sandbox's packages come from Ubuntu's snapshot server, the archive as it was on one date, so every sandbox gets exactly the same versions. That server is sometimes slow or refuses downloads for a while. The app then keeps trying for about ten minutes; after that:"),
    radio("imgsrc", "", s.image_fallback || "", "Stop and tell me (recommended)", "Nothing changes: try again later.", () => pick("")),
    radio("imgsrc", "archive", s.image_fallback || "", "Use Ubuntu's live archive", "The current versions of the same packages, from archive.ubuntu.com. Still checked against Ubuntu's signing key, but not the pinned versions.", () => pick("archive")),
    radio("imgsrc", "mirror", s.image_fallback || "", "Use my mirror of the Ubuntu archive", "For example one on your own network. Packages are still checked against Ubuntu's signing key. https, or http on your local network only.", () => {
      if (!mirror.value.trim()) { toast("Enter the mirror's address, then Save.", "info", 3000); mirror.focus(); return; }
      pick("mirror"); }),
    h("div", { class: "row small" }, "Mirror:", mirror, h("button", { class: "small", onclick: () => save({ image_mirror: mirror.value.trim(), ...(mirror.value.trim() ? { image_fallback: "mirror" } : {}) }) }, "Save")));
}

// removing the sandbox, everything of the app's in Podman, and Podman itself (for uninstalling)
function removalSettings(r, w) {
  const st = r.state || {};
  const p = r.podman;
  const also = h("input", { type: "checkbox" });
  let status = null;
  if (st.state === "removing") status = h("div", { class: "small" }, h("span", { class: "spinner" }), ` ${st.step || "Removing…"}`,
    st.command ? h("button", { class: "small ghost", onclick: () => guarded(() => api("POST", "/api/admin/cancel", { what: "removal" })) }, "Cancel") : null,
    st.podman ? h("div", { class: "small muted" }, "If your computer asks for your password, that's Podman's uninstall.") : null);
  else if (st.state === "failed") status = h("div", { class: "err small" }, st.error,
    st.output ? h("details", {}, h("summary", {}, "What it printed"), h("pre", { class: "small mono" }, st.output)) : null);
  else if (st.state === "done") status = h("div", { class: "small" }, st.podman ? "The sandbox and Podman are removed." : "The sandbox is removed.",
    st.kept?.length ? ` Podman's other containers, images or volumes were left alone (${st.kept.length}).` : "",
    st.leaves_dependencies ? " The packages Podman needed are still installed: sudo apt autoremove removes them, with any others nothing needs." : "");
  return h("div", {}, h("h4", {}, "Remove the sandbox"),
    h("p", { class: "small muted" }, "Before uninstalling DA Vibe Manager, or to free the space: this deletes the sandbox, its files and its images (a few GB), and everything else this app put in Podman. Your apps, their changes, your builds, chats and backups aren't touched. It's made again if you use the assistant again."),
    p ? h("label", { class: "radio" }, also, h("div", {}, h("div", {}, "Also uninstall Podman"),
      h("div", { class: "small muted" }, p.installed_by_app ? `This app installed it (${p.packages.join(", ")}). ` : "Podman may have been installed before this app, and other programs may use it. ",
        "Its other containers, images and volumes, if any, are left alone. This runs, as administrator: ", h("code", { class: "mono" }, p.command || p.terminal || "(nothing this app can run here)")))) : null,
    status,
    h("button", { class: "small danger", disabled: st.state === "removing" || (w.state === "removed" && !p), onclick: () => guarded(async () => {
      const podmanToo = also.checked;
      if (!(await confirmModal(podmanToo ? "Remove the sandbox and Podman?" : "Remove the sandbox?",
        `The sandbox, its files and images are deleted${podmanToo ? ", then Podman is uninstalled (your computer asks for your password)" : ""}. Work the assistant hasn't delivered yet is lost. Your apps, chats and backups aren't touched.`,
        "Remove", "danger"))) return;
      await api("POST", "/api/sandbox/remove", { podman: podmanToo }); }) }, "Remove the sandbox…"));
}

// ------------------------------------------------------------------ composer & wiring

function autosize() {
  const ta = $("#input");
  ta.style.height = "auto";
  ta.style.height = `${Math.min(ta.scrollHeight, 160)}px`;
  if (S.state) renderStatus();
}

async function send(ev) {
  ev?.preventDefault();
  // one at a time: the box is emptied once the message is sent (its files put into the sandbox first),
  // and Enter held down or pressed again meanwhile would send it again
  if (S.sending) return;
  const message = $("#input").value.trim();
  if (S.files.some((f) => f.uploading)) { toast("Wait a moment: the files are still being added.", "info", 3000); return; }
  const files = S.files.filter((f) => f.id);
  if (!message && !files.length) return;
  S.sending = true;
  try {
    await guarded(async () => {
      await api("POST", "/api/send", { message, attachments: files.map((f) => f.id) });
      $("#input").value = "";
      for (const f of files) if (f.url) URL.revokeObjectURL(f.url);
      S.files = S.files.filter((f) => !files.includes(f));
      renderFiles();
      autosize();
    });
  } finally { S.sending = false; }
}

// ---- files the user attaches: added at once (a picture is cleaned of its hidden details there),
// put into the sandbox with the message they go with

function filesEl(files) {
  if (!files?.length) return null;
  return h("div", { class: "msg-files" }, files.map((f) => (f.kind === "image"
    ? authImg(`/api/attachments/${encodeURIComponent(f.id)}`)
    : h("span", { class: "chip", title: f.path }, `📄 ${f.name} · ${fmtBytes(f.size)}`))));
}

function renderFiles() {
  const box = $("#attachments");
  box.classList.toggle("hidden", !S.files.length);
  box.replaceChildren(...S.files.map((f) => h("div", { class: `attachment${f.uploading ? " uploading" : ""}`, title: f.name },
    f.url ? h("img", { src: f.url, alt: "" }) : h("span", {}, "📄"),
    h("span", { class: "fname" }, f.name),
    h("span", { class: "small muted" }, f.uploading ? "adding…" : fmtBytes(f.size)),
    h("button", { type: "button", class: "icon-btn x", title: "Remove", onclick: () => removeFile(f) }, "×"))));
  if (S.state) renderStatus();
}

// Every picture is shown before it is attached, to black out what shouldn't reach the AI: drag rectangles over
// it, then Attach (DA Toolkit's redactImage, Nov 2026). The black is painted into the picture's own pixels in
// this window, so what was under it never leaves it; a picture with nothing blacked out goes as it was. The app
// then makes it again from its pixels alone (safety/images.py), so no location, camera or dates go with it.
// Resolves the picture to attach, or null for Cancel; one this page can't show goes as it was, to the app.
const REDACT_MAX = 4000;          // the editor's working size, on the long side
function redactPicture(file) {
  return new Promise((resolve) => {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onerror = () => { URL.revokeObjectURL(url); resolve(file); };
    img.onload = () => {
      const scale = Math.min(1, REDACT_MAX / Math.max(img.naturalWidth, img.naturalHeight));
      const canvas = h("canvas", { class: "redact-canvas" });
      canvas.width = Math.round(img.naturalWidth * scale);
      canvas.height = Math.round(img.naturalHeight * scale);
      const ctx = canvas.getContext("2d");
      const rects = [];
      let drag = null, result = null;
      const count = h("span", { class: "muted small" });
      const draw = () => {
        ctx.globalAlpha = 1;
        ctx.globalCompositeOperation = "source-over";
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        ctx.fillStyle = "#000";                  // opaque black painted into the one bitmap: no layers
        for (const b of rects) ctx.fillRect(b.x, b.y, b.w, b.h);
        if (drag) {
          ctx.fillRect(drag.x, drag.y, drag.w, drag.h);
          ctx.strokeStyle = "#e5534b";
          ctx.lineWidth = Math.max(2, canvas.width / 500);
          ctx.strokeRect(drag.x, drag.y, drag.w, drag.h);
        }
        count.textContent = rects.length ? `${rects.length} area${rects.length === 1 ? "" : "s"} blacked out` : "Nothing blacked out yet";
      };
      const pt = (e) => {
        const b = canvas.getBoundingClientRect();
        return { x: Math.max(0, Math.min(canvas.width, (e.clientX - b.left) * canvas.width / b.width)),
          y: Math.max(0, Math.min(canvas.height, (e.clientY - b.top) * canvas.height / b.height)) };
      };
      const move = (e) => {
        if (!drag) return;
        const p = pt(e);
        Object.assign(drag, { x: Math.min(drag.x0, p.x), y: Math.min(drag.y0, p.y), w: Math.abs(p.x - drag.x0), h: Math.abs(p.y - drag.y0) });
        draw();
      };
      const up = () => {
        if (drag && drag.w > 2 && drag.h > 2) rects.push(snapBox(drag, canvas.width, canvas.height));
        drag = null;
        draw();
      };
      canvas.addEventListener("mousedown", (e) => { e.preventDefault(); const p = pt(e); drag = { x0: p.x, y0: p.y, x: p.x, y: p.y, w: 0, h: 0 }; });
      window.addEventListener("mousemove", move);
      window.addEventListener("mouseup", up);
      const zoom = h("button", { type: "button", class: "small", onclick: () => {
        canvas.classList.toggle("fit");
        zoom.textContent = canvas.classList.contains("fit") ? "Actual size" : "Fit to window";
      } }, "Actual size");
      canvas.classList.add("fit");
      const m = modal({ title: `${file.name || "The picture"}: black out anything sensitive`,
        body: h("div", { class: "redact" },
          h("div", { class: "row", style: "align-items:center" }, h("div", { class: "muted small", style: "flex:1" },
            "Drag over anything that shouldn't reach the AI (names, addresses, keys). What you black out is replaced with black pixels before the picture leaves this window. ", count), zoom),
          h("div", { class: "redact-wrap" }, canvas)),
        buttons: [
          { label: "Undo", onClick: () => { rects.pop(); draw(); return true; } },
          { label: "Clear", onClick: () => { rects.length = 0; draw(); return true; } },
          { label: "Cancel" },
          { label: "Attach", kind: "primary", onClick: async () => {
            drag = null;
            draw();
            if (!rects.length) { result = file; return; }
            const type = file.type === "image/jpeg" ? "image/jpeg" : "image/png";
            const blob = await new Promise((done) => canvas.toBlob(done, type, 0.92));
            const name = (file.name || "picture").replace(/\.[^.]*$/, "") + (type === "image/jpeg" ? ".jpg" : ".png");
            result = blob ? new File([blob], name, { type }) : null;
          } }],
        onClose: () => {
          window.removeEventListener("mousemove", move);
          window.removeEventListener("mouseup", up);
          URL.revokeObjectURL(url);
          resolve(result);
        } });
      m.box.classList.add("wide");
      draw();
    };
    img.src = url;
  });
}

// A box dragged out, snapped outwards to whole pixels: a fractional one would be anti-aliased, its edge pixels
// only partly black, with a trace of what was under them.
function snapBox(b, width, height) {
  const x = Math.max(0, Math.floor(b.x)), y = Math.max(0, Math.floor(b.y));
  return { x, y, w: Math.min(width, Math.ceil(b.x + b.w)) - x, h: Math.min(height, Math.ceil(b.y + b.h)) - y };
}

async function addFiles(list) {
  for (let file of list) {
    if (S.files.length >= 10) { toast("At most 10 files with one message.", "error"); break; }
    if (file.type?.startsWith("image/")) {
      file = await redactPicture(file);        // shown first, to black out what shouldn't go
      if (!file) continue;                      // Cancel: not attached
    }
    const f = { name: file.name || "pasted-picture.png", size: file.size, uploading: true,
      url: file.type.startsWith("image/") ? URL.createObjectURL(file) : null };
    S.files.push(f);
    renderFiles();
    try {
      const res = await fetch("/api/attachments", { method: "POST", body: file,
        headers: { "X-Token": TOKEN, "X-Filename": encodeURIComponent(f.name), "Content-Type": "application/octet-stream" } });
      let data = {};
      try { data = await res.json(); } catch { /* empty */ }
      if (!res.ok) throw new Error(data.error || `${res.status} ${res.statusText}`);
      if (!S.files.includes(f)) { api("DELETE", `/api/attachments/${data.id}`).catch(() => {}); continue; }   // removed meanwhile
      Object.assign(f, data, { uploading: false });
    } catch (e) {
      S.files = S.files.filter((x) => x !== f);
      if (f.url) URL.revokeObjectURL(f.url);
      toast(e.message, "error");
    }
    renderFiles();
  }
}

function removeFile(f) {
  S.files = S.files.filter((x) => x !== f);
  if (f.url) URL.revokeObjectURL(f.url);
  if (f.id) api("DELETE", `/api/attachments/${f.id}`).catch(() => {});
  renderFiles();
}

function wireFiles() {
  const input = $("#file-input");
  $("#attach-btn").addEventListener("click", () => input.click());
  input.addEventListener("change", () => { addFiles([...input.files]); input.value = ""; });
  $("#input").addEventListener("paste", (e) => {
    const files = [...(e.clipboardData?.files || [])];
    if (files.length) { e.preventDefault(); addFiles(files); }
  });
  const hasFiles = (e) => [...(e.dataTransfer?.types || [])].includes("Files");
  let depth = 0;
  document.addEventListener("dragenter", (e) => { if (hasFiles(e)) { depth++; document.body.classList.add("dropping"); } });
  document.addEventListener("dragleave", (e) => { if (hasFiles(e) && --depth <= 0) { depth = 0; document.body.classList.remove("dropping"); } });
  document.addEventListener("dragover", (e) => {
    const what = dropping(e.dataTransfer?.types, e.target);
    if (what === "default") return;
    e.preventDefault();
    if (what === "cancel" && e.dataTransfer) e.dataTransfer.dropEffect = "none";
  });
  document.addEventListener("drop", (e) => {
    const what = dropping(e.dataTransfer?.types, e.target);
    if (what === "default") return;
    e.preventDefault();
    if (what === "cancel") return;
    depth = 0;
    document.body.classList.remove("dropping");
    if (S.state?.ready && !S.panel) addFiles([...e.dataTransfer.files]);
  });
}

// What a drop on the page does: files are attached ("files"); text dropped into a box to type in goes there
// ("default"); anything else, a link or text dropped on the page itself, would load in place of the
// window's own page (a browser does that, WebKitGTK too), so it is cancelled ("cancel").
function dropping(types, target) {
  if ([...(types || [])].includes("Files")) return "files";
  return target?.closest?.("textarea, input, [contenteditable]") ? "default" : "cancel";
}

function hideMenu() { $("#menu").classList.add("hidden"); }

function init() {
  $("#composer").addEventListener("submit", send);
  $("#input").addEventListener("input", autosize);
  $("#input").addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) send(e); });
  $("#stop-btn").addEventListener("click", () => guarded(() => api("POST", "/api/stop")));
  wireFiles();
  guardInsecureLinks();
  $("#new-btn").addEventListener("click", () => guarded(() => api("POST", "/api/chats/new")));
  $("#menu-btn").addEventListener("click", (e) => { e.stopPropagation(); $("#menu").classList.toggle("hidden"); });
  document.addEventListener("click", (e) => { if (!e.target.closest(".menu")) hideMenu(); });
  $("#menu").addEventListener("click", (e) => {
    const a = e.target.closest("button")?.dataset.act;
    hideMenu();
    if (a === "quit") {
      guarded(async () => {
        if (!(await confirmModal("Quit DA Vibe Manager?", "The assistant stops until you start the app again.", "Quit", "danger"))) return;
        await api("POST", "/api/quit");
        S.ended = true;
        document.body.replaceChildren(h("div", { class: "quit-note" }, h("h2", {}, "DA Vibe Manager has quit."), h("p", {}, "You can close this window.")));
      });
    } else if (a) openPanel(a);
  });
  $("#panel-back").addEventListener("click", closePanel);
  document.addEventListener("keydown", (e) => {
    // a dialog's Escape is its own (dialogKeys): it closes that dialog, never the panel under it too
    if (e.key !== "Escape" || e.defaultPrevented || MODALS.length) return;
    if (S.panel) closePanel();
  });
  if (DESKTOP) document.body.classList.add("desktop");
  if (!LAUNCH) return TOKEN ? connect() : noAccess(NO_TOKEN);
  launchToken(LAUNCH).then((t) => { TOKEN = t; connect(); }, (e) => {
    S.ended = true;
    document.body.replaceChildren(h("div", { class: "quit-note" }, h("h2", {}, "This link can't open DA Vibe Manager."), h("p", {}, e.message)));
  });
}

init();
