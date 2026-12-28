// Open context menus with a long press on every touch device.
//
// iOS/iPadOS Safari never fires "contextmenu" on a long press; Android fires
// it, but draggable entries can turn the press into a drag instead. We do not
// gate on (pointer: coarse) because hybrid laptops have touch too: real touch
// events only, mouse behaviour is untouched.

const HOLD_MS = 500;
const MOVE_PX = 10;
const SUPPRESS_MS = 700;

const SKIP_SELECTOR = "input, textarea, select, [contenteditable], .sheet, .menu";

function shouldSkip(target) {
  if (!(target instanceof Element)) return true;
  const blocked = target.closest(SKIP_SELECTOR);
  if (!blocked) return false;
  // xterm's hidden input sits inside the terminal and counts as terminal.
  if (blocked.matches(".xterm-helper-textarea")) {
    return Boolean(blocked.closest(".sheet, .menu"));
  }
  return true;
}

export function enableLongPress() {
  let timer = null;
  let startX = 0;
  let startY = 0;
  let pressTarget = null;
  let fired = false;
  let suppressUntil = 0;
  let swallowClickUntil = 0;
  let lastPointerType = null;
  let dragDisabledEl = null;

  function cancelTimer() {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  }

  function detachTargetListeners() {
    if (!pressTarget) return;
    pressTarget.removeEventListener("touchend", onTargetEnd);
    pressTarget.removeEventListener("touchcancel", onTargetEnd);
    pressTarget = null;
  }

  function restoreDraggable() {
    if (dragDisabledEl) {
      dragDisabledEl.draggable = true;
      dragDisabledEl = null;
    }
  }

  function resetPress() {
    cancelTimer();
    detachTargetListeners();
    fired = false;
  }

  function onTargetEnd(event) {
    cancelTimer();
    if (fired) {
      const now = Date.now();
      if (event.type === "touchend") {
        // Without this the emulated mousedown/click closes the menu or opens the file.
        if (event.cancelable) event.preventDefault();
        swallowClickUntil = now + SUPPRESS_MS;
      }
      suppressUntil = now + SUPPRESS_MS;
      fired = false;
    }
    detachTargetListeners();
  }

  function fire() {
    timer = null;
    const x = startX;
    const y = startY;
    // The grid may have re-rendered during the hold, detaching pressTarget.
    const node = document.elementFromPoint(x, y) || pressTarget;
    if (!node) return;
    // Every menu calls preventDefault(). Where nothing opened (a plain button
    // held a little long) the press stays an ordinary tap.
    fired = !node.dispatchEvent(new MouseEvent("contextmenu", {
      bubbles: true,
      cancelable: true,
      view: window,
      clientX: x,
      clientY: y,
      button: 2,
    }));
    if (!fired) return;
    try {
      if (navigator.vibrate) navigator.vibrate(10);
    } catch { /* unsupported or blocked */ }
  }

  document.addEventListener("touchstart", (event) => {
    resetPress();
    suppressUntil = 0;
    swallowClickUntil = 0;

    // A second finger cancels any pending hold.
    if (event.touches.length !== 1) return;
    if (shouldSkip(event.target)) return;

    const touch = event.touches[0];
    startX = touch.clientX;
    startY = touch.clientY;
    pressTarget = event.target;

    // Attach directly to the touched node: if it is removed from the DOM,
    // its touchend/touchcancel will not bubble to document.
    pressTarget.addEventListener("touchend", onTargetEnd, { passive: false });
    pressTarget.addEventListener("touchcancel", onTargetEnd, { passive: false });

    timer = setTimeout(fire, HOLD_MS);
  }, { capture: true, passive: true });

  document.addEventListener("touchmove", (event) => {
    if (timer === null || event.touches.length !== 1) return;
    const touch = event.touches[0];
    const dx = touch.clientX - startX;
    const dy = touch.clientY - startY;
    if (dx * dx + dy * dy > MOVE_PX * MOVE_PX) cancelTimer();
  }, { capture: true, passive: true });

  document.addEventListener("scroll", () => {
    if (timer !== null) cancelTimer();
  }, { capture: true, passive: true });

  window.addEventListener("contextmenu", (event) => {
    if (!event.isTrusted) return;
    if (lastPointerType === "mouse") return;
    if (fired || Date.now() < suppressUntil) {
      event.preventDefault();
      event.stopImmediatePropagation();
      return;
    }
    if (timer !== null) {
      cancelTimer();
      fired = true;
    }
  }, { capture: true });

  window.addEventListener("click", (event) => {
    if (!swallowClickUntil) return;
    if (Date.now() > swallowClickUntil) {
      swallowClickUntil = 0;
      return;
    }
    if (event.target instanceof Element && event.target.closest(".menu")) {
      swallowClickUntil = 0;
      return;
    }
    swallowClickUntil = 0;
    event.preventDefault();
    event.stopImmediatePropagation();
  }, { capture: true });

  // Track the last pointer type for contextmenu suppression, and disable
  // HTML5 dragging for touch pointers so a long press never turns into a drag.
  window.addEventListener("pointerdown", (event) => {
    lastPointerType = event.pointerType;
    restoreDraggable();
    if (event.pointerType === "touch" && event.target instanceof Element) {
      const draggable = event.target.closest('[draggable="true"]');
      if (draggable) {
        draggable.draggable = false;
        dragDisabledEl = draggable;
      }
    }
  }, { capture: true, passive: true });

  window.addEventListener("pointerup", restoreDraggable, { capture: true, passive: true });
  window.addEventListener("pointercancel", restoreDraggable, { capture: true, passive: true });
}
