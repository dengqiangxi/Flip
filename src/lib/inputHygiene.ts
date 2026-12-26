const NON_TEXT_INPUT_TYPES = new Set([
  'checkbox',
  'radio',
  'button',
  'submit',
  'reset',
  'file',
  'range',
  'color',
  'hidden',
  'image',
]);

function isEditableTextControl(el: Element): el is HTMLInputElement | HTMLTextAreaElement | HTMLElement {
  const tag = el.tagName;
  if (tag === 'TEXTAREA') return true;
  if (tag === 'INPUT') {
    const inputType = (el.getAttribute('type') ?? 'text').toLowerCase();
    return !NON_TEXT_INPUT_TYPES.has(inputType);
  }
  const ce = el.getAttribute('contenteditable');
  return ce !== null && ce.toLowerCase() !== 'false';
}

/**
 * Disables native macOS WKWebView autocorrect, autocapitalize, and spellcheck red underlines
 * on terminal/SSH/DevOps form controls unless explicitly opted in via `data-allow-autocorrect="true"`.
 */
export function applyInputHygiene(el: Element): void {
  if (!isEditableTextControl(el)) return;
  if (el.getAttribute('data-allow-autocorrect') === 'true') return;

  if (el.getAttribute('autocorrect') !== 'off') {
    el.setAttribute('autocorrect', 'off');
  }
  if (el.getAttribute('autocapitalize') !== 'off') {
    el.setAttribute('autocapitalize', 'off');
  }
  if (el.getAttribute('spellcheck') !== 'false') {
    el.setAttribute('spellcheck', 'false');
  }
  if ('spellcheck' in el) {
    (el as HTMLElement).spellcheck = false;
  }
  if ((el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') && !el.hasAttribute('autocomplete')) {
    el.setAttribute('autocomplete', 'off');
  }
}

function scanSubtree(node: Node): void {
  if (!(node instanceof Element)) return;
  applyInputHygiene(node);
  const descendants = node.querySelectorAll('input, textarea, [contenteditable]');
  for (let i = 0; i < descendants.length; i += 1) {
    applyInputHygiene(descendants[i]);
  }
}

/**
 * Installs a global DOM guard (initial pass + MutationObserver + capture-phase focusin)
 * so every input/textarea rendered anywhere in Flip has autocorrect/autocapitalize/spellcheck disabled.
 */
export function installGlobalInputHygiene(doc: Document = document): () => void {
  const root = doc.documentElement;
  if (root) {
    scanSubtree(root);
  }

  const observer =
    typeof MutationObserver !== 'undefined' && root
      ? new MutationObserver((mutations) => {
          for (const mutation of mutations) {
            for (let i = 0; i < mutation.addedNodes.length; i += 1) {
              scanSubtree(mutation.addedNodes[i]);
            }
          }
        })
      : null;

  if (observer && root) {
    observer.observe(root, { childList: true, subtree: true });
  }

  const onFocusIn = (event: Event) => {
    if (event.target instanceof Element) {
      applyInputHygiene(event.target);
    }
  };
  doc.addEventListener('focusin', onFocusIn, true);

  // Suppress native WKWebView/Safari "Reload / Inspect" context menu on non-editable UI chrome
  // while preserving custom component context menus, form inputs, editors, and active text selections.
  const onContextMenu = (event: MouseEvent) => {
    if (event.defaultPrevented) return;
    if (import.meta.env.DEV && event.shiftKey) return;
    const target = event.target instanceof Element ? event.target : null;
    if (target) {
      const editable = target.closest(
        'input, textarea, [contenteditable]:not([contenteditable="false"]), .cm-content',
      );
      if (editable && isEditableTextControl(editable)) return;
      if (target.closest('.cm-content')) return;
    }
    const sel = doc.getSelection?.()?.toString();
    if (sel && sel.trim().length > 0) return;
    event.preventDefault();
  };
  doc.addEventListener('contextmenu', onContextMenu, false);

  return () => {
    observer?.disconnect();
    doc.removeEventListener('focusin', onFocusIn, true);
    doc.removeEventListener('contextmenu', onContextMenu, false);
  };
}

/** Keep list activation separate from IME confirmation and application shortcuts. */
export function ignoreRowKey(event: KeyboardEvent): boolean {
  return event.defaultPrevented || event.isComposing || event.keyCode === 229 ||
    event.metaKey || event.ctrlKey || event.altKey ||
    (event.repeat && (event.key === 'Enter' || event.key === ' '));
}
