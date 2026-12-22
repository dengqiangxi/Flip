export interface EditorKeyEventLike {
  key: string;
  shiftKey: boolean;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
}

export type EditorTextareaKeyAction =
  | 'toggle-tab-indent'
  | 'insert-spaces'
  | 'passthrough';

export type EditorWindowKeyAction =
  | 'save'
  | 'dismiss-discard'
  | 'release-editor-focus'
  | 'attempt-close'
  | 'passthrough';

export function resolveEditorTextareaKeyAction(
  event: EditorKeyEventLike,
  state: { effectiveReadOnly: boolean; tabIndentMode: boolean },
): EditorTextareaKeyAction {
  if (state.effectiveReadOnly) {
    return 'passthrough';
  }
  if (
    event.ctrlKey &&
    !event.metaKey &&
    !event.altKey &&
    !event.shiftKey &&
    event.key.toLowerCase() === 'm'
  ) {
    return 'toggle-tab-indent';
  }
  if (
    event.key === 'Tab' &&
    state.tabIndentMode &&
    !event.shiftKey &&
    !event.ctrlKey &&
    !event.metaKey &&
    !event.altKey
  ) {
    return 'insert-spaces';
  }
  return 'passthrough';
}

export function resolveEditorWindowKeyAction(
  event: EditorKeyEventLike,
  state: { confirmDiscard: boolean; isTextareaFocused: boolean },
): EditorWindowKeyAction {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 's') {
    return 'save';
  }
  if (event.key === 'Escape') {
    if (state.confirmDiscard) {
      return 'dismiss-discard';
    }
    if (state.isTextareaFocused) {
      return 'release-editor-focus';
    }
    return 'attempt-close';
  }
  return 'passthrough';
}

export function insertTwoSpacesAtSelection(
  draft: string,
  selectionStart: number,
  selectionEnd: number,
): { nextDraft: string; nextCursor: number } {
  const nextDraft = `${draft.slice(0, selectionStart)}  ${draft.slice(selectionEnd)}`;
  return {
    nextDraft,
    nextCursor: selectionStart + 2,
  };
}
