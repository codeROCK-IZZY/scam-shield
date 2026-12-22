"use strict";

const $ = (id) => document.getElementById(id);
const TIER_WORD = { strong: "strong sign", medium: "warning sign", weak: "adds weight" };

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return node;
}

// Rebuild the message with each quoted sign highlighted. Text only: nothing from the message is ever parsed as HTML,
// and links are shown as plain words, never as clickable links.
function markMessage(text, flags) {
  // Offsets come from Python, which counts characters (code points); JavaScript strings count UTF-16 units.
  const chars = Array.from(text);
  const cut = (a, b) => chars.slice(a, b).join("");
  const spans = flags
    .map((f, i) => ({ start: f.start, end: f.end, tier: f.tier, n: i + 1 }))
    .filter((s) => s.start >= 0 && s.end > s.start && s.end <= chars.length)
    .sort((a, b) => a.start - b.start || b.end - a.end);
  const out = $("marked");
  out.replaceChildren();
  let pos = 0;
  for (const s of spans) {
    if (s.start < pos) continue; // overlaps an earlier highlight: the list below still shows it
    out.append(cut(pos, s.start));
    out.append(el("mark", { class: s.tier }, cut(s.start, s.end)), el("span", { class: "ref", "aria-label": `sign ${s.n}` }, s.n));
    pos = s.end;
  }
  out.append(cut(pos));
}

function summaryLine(r) {
  const n = r.flags.length;
  if (r.verdict === "low") {
    return n ? "Only a minor sign on its own, which ordinary messages have too." : "We found none of the usual warning signs.";
  }
  return n === 1 ? "1 warning sign. The words behind it are marked below." : `${n} warning signs. The words behind them are marked below.`;
}

function render(text, r) {
  $("headline").textContent = r.headline;
  const v = $("verdict");
  v.className = `verdict ${r.verdict}`;
  void v.offsetWidth; // restart the reveal
  v.classList.add("shown");
  $("summary").textContent = summaryLine(r);

  markMessage(text, r.flags);
  $("marked-wrap").hidden = r.flags.length === 0;

  const signs = $("signs");
  signs.replaceChildren();
  r.flags.forEach((f, i) => {
    signs.append(
      el("li", {},
        el("span", { class: `ref ${f.tier}`, "aria-hidden": "true" }, i + 1),
        el("div", { class: "sign-title" }, f.title + " ", el("span", { class: "tier" }, `(${TIER_WORD[f.tier]})`)),
        el("p", { class: "sign-quote" }, f.quote ? `“${f.quote}”` : ""),
        el("p", { class: "sign-why" }, f.why)));
  });
  $("signs-wrap").hidden = r.flags.length === 0;

  const links = $("links");
  links.replaceChildren();
  for (const ln of r.links) {
    const bad = ln.problems.length > 0;
    const li = el("li", {},
      el("p", { class: "link-raw" }, ln.raw),
      el("p", { class: `link-domain${bad ? " bad" : ""}` }, ln.domain));
    if (bad) li.append(el("ul", {}, ...ln.problems.map((p) => el("li", {}, `It ${p}.`))));
    else li.append(el("p", { class: "link-ok" }, ln.official_for ? `This is a real ${ln.official_for} website. Still safest to open the app or type the address yourself.` : "Nothing unusual about the address itself. That doesn't make the page safe."));
    links.append(li);
  }
  $("links-wrap").hidden = r.links.length === 0;

  const steps = $("steps");
  steps.replaceChildren(...r.advice.steps.map((s) => {
    const li = el("li", {}, s.text);
    if (s.url) li.append(" ", el("a", { href: s.url, rel: "noopener" }, new URL(s.url).hostname.replace(/^www\./, "")));
    return li;
  }));
  const acted = r.advice.if_you_already_acted;
  $("acted").replaceChildren(...acted.map((s) => {
    const li = el("li", {}, s.text);
    if (s.url) li.append(" ", el("a", { href: s.url, rel: "noopener" }, new URL(s.url).hostname.replace(/^www\./, "")));
    return li;
  }));
  $("acted-wrap").hidden = acted.length === 0;

  $("result").hidden = false;
  $("result").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
  $("headline").setAttribute("tabindex", "-1");
  $("headline").focus({ preventScroll: true });
}

async function check(text) {
  const go = $("go");
  go.disabled = true;
  go.textContent = "Checking…";
  $("error").hidden = true;
  try {
    const res = await fetch("api/check", {
      method: "POST",
      headers: { "content-type": "application/json", "x-secondlook": "1" },
      body: JSON.stringify({ text }),
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(typeof body.detail === "string" ? body.detail : "That message couldn't be checked. Paste between 2 and 2,000 characters.");
    }
    render(text, await res.json());
  } catch (e) {
    $("error").textContent = e.message || "Couldn't reach the checker. Check your connection and try again.";
    $("error").hidden = false;
  } finally {
    go.disabled = false;
    go.textContent = "Check this message";
  }
}

$("form").addEventListener("submit", (e) => {
  e.preventDefault();
  const text = $("message").value.trim();
  if (text.length < 2) {
    $("error").textContent = "Paste the message first.";
    $("error").hidden = false;
    return;
  }
  check(text);
});

$("again").addEventListener("click", () => {
  $("result").hidden = true;
  $("message").value = "";
  $("message").focus();
  window.scrollTo({ top: 0 });
});

fetch("api/examples")
  .then((r) => r.json())
  .then((list) => {
    $("examples").replaceChildren(...list.map((ex) => {
      const b = el("button", { type: "button" }, ex.label);
      b.addEventListener("click", () => {
        $("message").value = ex.text;
        check(ex.text);
      });
      return b;
    }));
  })
  .catch(() => {});
