// The navigation widget: clickable breadcrumb plus a grid of entries.
//
// One implementation serves both the main view (where clicking a folder cd's
// the real shell) and the Move destination picker (where clicking only browses).
// The difference is entirely in the callbacks the owner passes in, so the two
// can never drift apart in behaviour or appearance.

import { el } from "./ui.js";

const UNITS = ["B", "K", "M", "G", "T"];

export function formatSize(bytes) {
  if (bytes === null || bytes === undefined) return "";
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value < 10 && unit > 0 ? value.toFixed(1) : Math.round(value)}${UNITS[unit]}`;
}

// Used when the owner passes no icon table (and as its fallback values).
const FALLBACK_ICONS = { folder: "\u{1F4C1}", default: "\u{1F4C4}", executable: "\u2699\uFE0F", groups: [] };

// extension -> emoji, rebuilt only when the settings object changes.
let iconCache = { source: null, byExt: new Map() };

/** The emoji in front of an entry's name (Settings › File types › Icons). */
export function iconFor(entry, icons) {
  const table = icons || FALLBACK_ICONS;
  if (entry.dir) return table.folder || FALLBACK_ICONS.folder;
  if (iconCache.source !== table) {
    const byExt = new Map();
    for (const group of table.groups || []) {
      for (const ext of group.extensions || []) if (!byExt.has(ext)) byExt.set(ext, group.icon);
    }
    iconCache = { source: table, byExt };
  }
  const fromGroup = entry.ext ? iconCache.byExt.get(entry.ext) : null;
  if (fromGroup) return fromGroup;
  if (entry.executable) return table.executable || FALLBACK_ICONS.executable;
  return table.default || FALLBACK_ICONS.default;
}

export class Navigator {
  /**
   * @param {object} options
   * @param {HTMLElement} options.crumbs   container for breadcrumb segments
   * @param {HTMLElement} options.grid     container for entries
   * @param {(path:string)=>void} options.onNavigate      folder or crumb clicked
   * @param {(entry:object)=>void} [options.onOpenFile]   file clicked
   * @param {(event, entry|null)=>void} [options.onContext] right-click
   * @param {string} [options.emptyMessage]
   * @param {()=>object} [options.icons]   the file_icons settings
   * @param {boolean} [options.multiSelect] Ctrl/Cmd-click and Shift-click select
   * @param {(event, entries:object[])=>void} [options.onContextMany] right-click on a selection
   * @param {(entries:object[])=>string|null} [options.downloadManyUrl] one zip for a dragged selection
   */
  constructor(options) {
    this.crumbs = options.crumbs;
    this.grid = options.grid;
    this.onNavigate = options.onNavigate;
    this.onOpenFile = options.onOpenFile;
    this.onContext = options.onContext;
    // (entry) => absolute download URL; makes entries draggable out of the page.
    this.downloadUrl = options.downloadUrl || null;
    this.emptyMessage = options.emptyMessage || "Nothing here.";
    // () => the file_icons settings object; read at render time so a change
    // in Settings shows on the next render without rebuilding the widget.
    this.icons = options.icons || (() => null);
    this.listing = null;
    this.showAll = false;
    this.multiSelect = Boolean(options.multiSelect);
    this.onContextMany = options.onContextMany || null;
    this.downloadManyUrl = options.downloadManyUrl || null;
    // async (typed text) => error message, or null once it went there. Given,
    // the path bar turns into a text field: double-click its empty part (one
    // tap on a touch screen) or click a chevron, like a file manager's.
    this.onPathSubmit = options.onPathSubmit || null;
    this.editing = false;
    this.crumbsListing = null;
    // Selected entries by path, and where a Shift-click range starts.
    this.selected = new Set();
    this.anchor = null;

    // Wired unconditionally and checked at event time: app.js assigns
    // onContext after construction, so a constructor-time check would leave
    // the empty grid area with the browser's own menu.
    this.grid.addEventListener("contextmenu", (event) => {
      if (!this.onContext) return;
      if (event.target.closest(".entry")) return; // entries handle their own
      this.onContext(event, null);
    });
    if (this.crumbs) {
      this.crumbs.addEventListener("contextmenu", (event) => {
        if (this.editing) return; // the field keeps the browser's own copy/paste menu
        if (this.onContext) this.onContext(event, null);
      });
    }
    if (this.crumbs && this.onPathSubmit) {
      const onEmpty = (event) => !this.editing && !event.target.closest("button, input");
      this.crumbs.addEventListener("dblclick", (event) => {
        if (onEmpty(event)) this.editPath();
      });
      this.crumbs.addEventListener("click", (event) => {
        if (this.editing) return;
        if (event.target.closest(".crumb-sep")) { this.editPath(); return; }
        // No double-tap on a phone: one tap on the empty part is enough there.
        const touch = event.pointerType === "touch"
          || (!event.pointerType && window.matchMedia("(hover: none)").matches);
        if (touch && onEmpty(event)) this.editPath();
      });
    }
    if (this.multiSelect) {
      this.grid.addEventListener("keydown", (event) => {
        if (event.key === "Escape" && this.selected.size) {
          event.preventDefault();
          this.clearSelection();
        } else if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "a"
                   && this.listing && this.listing.entries) {
          event.preventDefault();
          this.selected = new Set(this.listing.entries.map((entry) => entry.path));
          this.paintSelection();
        }
      });
      // A click on the empty part of the grid drops the selection.
      this.grid.addEventListener("click", (event) => {
        if (!event.target.closest(".entry")) this.clearSelection();
      });
    }
  }

  /** The selected entries, in listing order. */
  selection() {
    if (!this.listing || !this.listing.entries) return [];
    return this.listing.entries.filter((entry) => this.selected.has(entry.path));
  }

  clearSelection() {
    if (!this.selected.size) return;
    this.selected.clear();
    this.paintSelection();
  }

  paintSelection() {
    for (const node of this.grid.querySelectorAll(".entry")) {
      node.classList.toggle("is-selected", this.selected.has(node.dataset.path));
    }
    this.grid.classList.toggle("has-selection", this.selected.size > 0);
  }

  /** Ctrl/Cmd-click toggles one entry, Shift-click selects a range. */
  selectClick(event, entry, index) {
    const entries = this.listing.entries;
    if (event.shiftKey) {
      const from = this.anchor !== null
        ? Math.max(0, entries.findIndex((item) => item.path === this.anchor))
        : index;
      const [lo, hi] = from < index ? [from, index] : [index, from];
      // Ctrl+Shift adds the range to what is already selected.
      if (!(event.ctrlKey || event.metaKey)) this.selected.clear();
      for (let i = lo; i <= hi; i += 1) this.selected.add(entries[i].path);
      if (this.anchor === null) this.anchor = entry.path;
    } else {
      if (this.selected.has(entry.path)) this.selected.delete(entry.path);
      else this.selected.add(entry.path);
      this.anchor = entry.path;
    }
    this.paintSelection();
  }

  get path() {
    return this.listing ? this.listing.path : null;
  }

  render(listing) {
    const previous = this.listing;
    this.listing = listing;
    this.renderCrumbs(listing);
    this.renderGrid(listing, previous ? previous.path : null);
  }

  renderCrumbs(listing) {
    if (!this.crumbs) return;
    this.crumbsListing = listing;
    if (this.editing) return; // drawn when the field closes
    const segments = listing.segments || [];
    this.crumbs.replaceChildren(...segments.map((segment, index) => {
      const button = el("button", {
        text: segment.label,
        title: segment.path,
        // Files dropped on a segment upload into that folder.
        "data-drop-dir": segment.path,
        onClick: () => this.onNavigate(segment.path),
      });
      // Each segment drags like a folder of the panel: onto the terminal it
      // types the path, out of the browser it downloads the folder as a zip.
      if (this.downloadUrl) {
        button.draggable = true;
        button.addEventListener("dragstart", (event) => {
          const name = (segment.path.split("/").filter(Boolean).pop()) || "root";
          this.setEntryDrag(event, { dir: true, name, path: segment.path });
        });
      }
      // The chevron between segments: a button that opens the path field
      // where the bar is editable, plain drawing elsewhere (Move picker).
      const last = index === segments.length - 1;
      const sep = last ? null : this.onPathSubmit
        ? el("button", { class: "crumb-sep", type: "button", title: "Edit the path",
                         "aria-label": "Edit the path" })
        : el("span", { class: "crumb-sep", "aria-hidden": "true" });
      return el("li", { class: "crumb" }, [button, sep]);
    }));
    // Keep the deepest segment in view when the path is long.
    this.crumbs.scrollLeft = this.crumbs.scrollWidth;
  }

  /** Swap the segments for a text field holding the whole path, selected. */
  editPath() {
    if (this.editing || !this.onPathSubmit || !this.crumbs) return;
    this.editing = true;
    const input = el("input", { class: "crumb-input", type: "text", spellcheck: "false",
                                autocomplete: "off", autocapitalize: "off",
                                "aria-label": "Folder path" });
    input.value = (this.crumbsListing && this.crumbsListing.path) || "";
    const error = el("span", { class: "crumb-error", role: "alert" });
    this.crumbs.classList.add("is-editing");
    this.crumbs.replaceChildren(el("li", { class: "crumb-edit" }, [input, error]));
    let busy = false;
    const close = () => {
      if (!this.editing) return;
      this.editing = false;
      this.crumbs.classList.remove("is-editing");
      if (this.crumbsListing) this.renderCrumbs(this.crumbsListing);
      else this.crumbs.replaceChildren();
    };
    const fail = (message) => {
      input.classList.add("is-invalid");
      error.textContent = message;
    };
    input.addEventListener("input", () => {
      input.classList.remove("is-invalid");
      error.textContent = "";
    });
    input.addEventListener("keydown", async (event) => {
      event.stopPropagation(); // Escape here is ours, not the sheet's or menu's
      if (event.key === "Escape") {
        event.preventDefault();
        close();
      } else if (event.key === "Enter") {
        event.preventDefault();
        if (busy) return;
        busy = true;
        let message;
        try {
          message = await this.onPathSubmit(input.value);
        } catch (err) {
          message = err.message || String(err);
        }
        busy = false;
        if (!this.editing) return;
        if (message) {
          fail(message);
          input.focus();
        } else {
          close();
        }
      }
    });
    input.addEventListener("blur", () => { if (!busy) close(); });
    input.focus();
    input.select();
  }

  renderGrid(listing, previousPath = null) {
    // The panel now re-renders whenever the folder changes underneath it, not
    // only when you navigate. Scrolled halfway down a long folder, a deleted
    // file would otherwise throw you back to the top.
    const scroll = previousPath === listing.path ? this.grid.scrollTop : 0;
    if (previousPath !== listing.path) {
      this.selected.clear();
      this.anchor = null;
    } else if (this.selected.size) {
      // Same folder re-rendered (something changed in it): keep what still exists.
      const present = new Set((listing.entries || []).map((entry) => entry.path));
      for (const path of this.selected) if (!present.has(path)) this.selected.delete(path);
    }
    this.renderGridInner(listing);
    this.grid.classList.toggle("has-selection", this.selected.size > 0);
    if (scroll) this.grid.scrollTop = scroll;
  }

  renderGridInner(listing) {
    if (listing.error) {
      this.grid.replaceChildren(el("div", { class: "empty" }, [
        el("b", { text: listing.error }),
      ]));
      return;
    }
    if (!listing.entries.length) {
      const hidden = listing.hidden_count
        ? ` ${listing.hidden_count} entries are hidden by your file-type filter.`
        : "";
      this.grid.replaceChildren(el("div", { class: "empty" }, [
        el("b", { text: this.emptyMessage }),
        el("span", { text: hidden }),
      ]));
      return;
    }

    const icons = this.icons();
    this.grid.replaceChildren(...listing.entries.map((entry, index) => {
      const classes = ["entry"];
      if (this.selected.has(entry.path)) classes.push("is-selected");
      if (entry.dir) classes.push("is-dir");
      if (entry.native) classes.push("is-native");
      if (entry.executable && !entry.dir) classes.push("is-exec");
      if (!entry.default_visible) classes.push("is-hidden-type");

      const node = el("button", {
        class: classes.join(" "),
        title: entry.path,
        "data-path": entry.path,
        // Read by the drag-and-drop upload: dropping on a folder uploads into it.
        "data-drop-dir": entry.dir ? entry.path : null,
        onClick: (event) => {
          if (this.multiSelect && (event.ctrlKey || event.metaKey || event.shiftKey)) {
            event.preventDefault();
            this.selectClick(event, entry, index);
            return;
          }
          // A plain click acts on this entry alone, as in any file manager.
          this.clearSelection();
          this.anchor = entry.path;
          if (entry.dir) this.onNavigate(entry.path);
          else if (this.onOpenFile) this.onOpenFile(entry);
        },
      }, [
        el("span", { class: "mark", text: iconFor(entry, icons), "aria-hidden": "true" }),
        el("span", { class: "label", text: entry.name }),
        el("span", { class: "meta", text: entry.dir ? "" : formatSize(entry.size) }),
      ]);

      if (this.downloadUrl) {
        // Drag an entry out of the browser onto the desktop or a folder to
        // download it; a folder arrives as a zip. "DownloadURL" is understood
        // by Chromium browsers (Chrome, Edge, Brave); elsewhere the drag
        // simply carries the link.
        node.draggable = true;
        node.addEventListener("dragstart", (event) => {
          const group = this.selected.has(entry.path) ? this.selection() : [];
          if (group.length > 1) {
            this.dragMany(event, group);
            return;
          }
          // Dragging an unselected entry drags just that one.
          this.clearSelection();
          this.setEntryDrag(event, entry, true);
          node.classList.add("is-dragging");
        });
        node.addEventListener("dragend", () => {
          for (const dragged of this.grid.querySelectorAll(".is-dragging")) {
            dragged.classList.remove("is-dragging");
          }
        });
      }

      if (this.onContext) {
        node.addEventListener("contextmenu", (event) => {
          event.stopPropagation();
          const group = this.selected.has(entry.path) ? this.selection() : [];
          if (group.length > 1 && this.onContextMany) {
            this.onContextMany(event, group);
            return;
          }
          // Right-click outside the selection: that entry alone, as elsewhere.
          this.clearSelection();
          this.onContext(event, entry);
        });
      }
      return node;
    }));
  }

  /** What one dragged file or folder carries. */
  setEntryDrag(event, entry, movable = false) {
    const url = this.downloadUrl(entry);
    const name = entry.dir ? `${entry.name}.zip` : entry.name;
    const type = entry.dir ? "application/zip" : "application/octet-stream";
    event.dataTransfer.effectAllowed = movable ? "copyMove" : "copy";
    event.dataTransfer.setData("DownloadURL", `${type}:${name}:${url}`);
    event.dataTransfer.setData("text/uri-list", url);
    event.dataTransfer.setData("text/plain", url);
    // Read back by app.js when the entry is dropped on the terminal or a folder.
    event.dataTransfer.setData("application/x-shellwalk-path", entry.path);
    if (movable) event.dataTransfer.setData("application/x-shellwalk-move", "1");
  }

  /**
   * Drag a selection. Out of the browser it downloads as one zip (Chromium's
   * DownloadURL carries a single file per drag); onto the terminal it types
   * every path; onto a folder it moves them there.
   */
  dragMany(event, group) {
    const transfer = event.dataTransfer;
    transfer.effectAllowed = "copyMove";
    const url = this.downloadManyUrl ? this.downloadManyUrl(group) : null;
    if (url) {
      const folder = (this.listing.path.split("/").filter(Boolean).pop()) || "root";
      transfer.setData("DownloadURL", `application/zip:${folder} (${group.length} items).zip:${url}`);
      transfer.setData("text/uri-list", url);
      transfer.setData("text/plain", url);
    }
    transfer.setData("application/x-shellwalk-paths", JSON.stringify(group.map((entry) => entry.path)));
    transfer.setData("application/x-shellwalk-move", "1");
    for (const node of this.grid.querySelectorAll(".entry.is-selected")) node.classList.add("is-dragging");

    // A small "N items" badge instead of the browser's picture of one row.
    const badge = el("div", { class: "drag-badge", text: `${group.length} items` });
    document.body.append(badge);
    transfer.setDragImage(badge, 12, 12);
    setTimeout(() => badge.remove(), 0);
  }
}
