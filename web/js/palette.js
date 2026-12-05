// Shellwalk — command palette.
//
// The top bar holds only the commands you pin there; the palette holds all of
// them. Open it with the ⌘ button or Ctrl+Shift+P, type a few letters of the
// name, description or command, press Enter. With nothing typed, the ones
// this browser ran last come first, so the usual ones are one tap away.
//
// Use counts live in this browser only (localStorage): the phone and the
// computer each learn their own habits, and the server stays out of it.

import { el, sheet, dismissSheet } from "./ui.js";

const USES_KEY = "shellwalk_command_uses";

function readUses() {
  try { return JSON.parse(localStorage.getItem(USES_KEY)) || {}; } catch { return {}; }
}

export function noteCommandUse(id) {
  const uses = readUses();
  const entry = uses[id] || { n: 0, last: 0 };
  uses[id] = { n: entry.n + 1, last: Date.now() };
  try { localStorage.setItem(USES_KEY, JSON.stringify(uses)); } catch { /* private mode */ }
}

// Higher is better; null means "does not match". Every word of the query must
// appear somewhere; a hit in the name counts more than one in the command.
function score(command, words) {
  const name = (command.name || "").toLowerCase();
  const desc = (command.description || "").toLowerCase();
  const code = (command.command || "").toLowerCase();
  let total = 0;
  for (const word of words) {
    if (name.startsWith(word)) total += 8;
    else if (name.split(/\s+/).some((part) => part.startsWith(word))) total += 6;
    else if (name.includes(word)) total += 4;
    else if (desc.includes(word)) total += 2;
    else if (code.includes(word)) total += 1;
    else if (subsequence(name, word)) total += 0.5;
    else return null;
  }
  return total;
}

function subsequence(text, word) {
  let at = 0;
  for (const char of word) {
    at = text.indexOf(char, at);
    if (at < 0) return false;
    at += 1;
  }
  return true;
}

function rank(commands, query) {
  const uses = readUses();
  const recency = (command) => (uses[command.id] || {}).last || 0;
  const count = (command) => (uses[command.id] || {}).n || 0;
  const byHabit = (a, b) => recency(b) - recency(a) || count(b) - count(a)
    || (a.order ?? 0) - (b.order ?? 0) || a.name.localeCompare(b.name);
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return [...commands].sort(byHabit);
  return commands
    .map((command) => ({ command, value: score(command, words) }))
    .filter((item) => item.value !== null)
    .sort((a, b) => b.value - a.value || byHabit(a.command, b.command))
    .map((item) => item.command);
}

/**
 * ctx: {
 *   commands()        -> current list (enabled ones only are shown)
 *   run(command)      -> runs it (asks to confirm when the command says so)
 *   pin(command, on)  -> puts it in / takes it out of the top bar
 *   edit(command)     -> opens the command form
 *   add()             -> opens the form for a new command
 *   manage()          -> opens Settings › Commands
 * }
 */
export function openCommandPalette(ctx) {
  let selected = 0;
  let shown = [];

  const input = el("input", {
    class: "palette-input",
    type: "search",
    placeholder: "Search saved commands…",
    autocomplete: "off",
    spellcheck: "false",
    "aria-label": "Search saved commands",
  });
  const list = el("ul", { class: "palette-list", role: "listbox" });
  const hint = el("p", { class: "palette-hint" });

  const choose = (command) => {
    dismissSheet();
    ctx.run(command);
  };

  const render = () => {
    const all = ctx.commands().filter((command) => command.enabled !== false);
    shown = rank(all, input.value);
    selected = Math.min(selected, Math.max(shown.length - 1, 0));
    list.replaceChildren(...shown.map((command, index) => {
      const pinned = command.topbar !== false;
      const row = el("li", {
        class: `palette-row${index === selected ? " is-selected" : ""}`,
        role: "option",
        "aria-selected": index === selected ? "true" : "false",
        "data-style": command.style && command.style !== "default" ? command.style : null,
      }, [
        el("button", { class: "palette-main", title: command.command, onClick: () => choose(command) }, [
          el("span", { class: "palette-name", text: command.name }),
          el("span", { class: "palette-code", text: command.description || command.command }),
        ]),
        el("button", {
          class: `ghost palette-pin${pinned ? " is-on" : ""}`,
          text: pinned ? "★" : "☆",
          title: pinned ? "In the top bar: tap to take it out" : "Put it in the top bar",
          "aria-label": pinned ? `Take ${command.name} out of the top bar` : `Put ${command.name} in the top bar`,
          onClick: async () => { await ctx.pin(command, !pinned); render(); },
        }),
        el("button", {
          class: "ghost palette-edit", text: "✎", title: "Edit",
          "aria-label": `Edit ${command.name}`,
          onClick: () => ctx.edit(command),
        }),
      ]);
      row.addEventListener("mousemove", () => {
        if (selected === index) return;
        selected = index;
        list.querySelectorAll(".palette-row").forEach((node, i) => {
          node.classList.toggle("is-selected", i === index);
          node.setAttribute("aria-selected", i === index ? "true" : "false");
        });
      });
      return row;
    }));
    hint.textContent = !all.length
      ? "No saved commands yet. Add one below."
      : (shown.length ? "" : "Nothing matches.");
    hint.hidden = !hint.textContent;
    const current = list.children[selected];
    if (current) current.scrollIntoView({ block: "nearest" });
  };

  input.addEventListener("input", () => { selected = 0; render(); });
  input.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (shown.length) { selected = (selected + 1) % shown.length; render(); }
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      if (shown.length) { selected = (selected - 1 + shown.length) % shown.length; render(); }
    } else if (event.key === "Enter" && !event.isComposing) {
      event.preventDefault();
      if (shown[selected]) choose(shown[selected]);
    } else if (event.key === "Escape") {
      event.preventDefault();
      dismissSheet();
    }
  });

  const { panel } = sheet({
    title: "Commands",
    narrow: true,
    body: el("div", { class: "sheet-body palette-body" }, [input, hint, list]),
    footer: el("div", { class: "sheet-foot palette-foot" }, [
      el("span", { class: "palette-keys", text: "★ = in the top bar · Ctrl+Shift+P" }),
      el("button", { class: "btn", text: "Manage…", onClick: () => ctx.manage() }),
      el("button", { class: "btn btn--primary", text: "+ New", onClick: () => ctx.add() }),
    ]),
  });
  panel.classList.add("sheet--palette");
  render();
  // On a computer, type at once. On a phone the keyboard would cover half the
  // list, and the usual commands are already at the top: tap the box to search.
  if (window.matchMedia("(hover: none)").matches) input.blur();
  else input.focus();
}
