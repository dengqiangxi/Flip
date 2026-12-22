import { describe, expect, it } from 'vitest';
import {
  insertTwoSpacesAtSelection,
  resolveEditorTextareaKeyAction,
  resolveEditorWindowKeyAction,
  type EditorKeyEventLike,
} from './sftpEditorKeyboard';

function keyEvent(overrides: Partial<EditorKeyEventLike> & { key: string }): EditorKeyEventLike {
  return {
    shiftKey: false,
    ctrlKey: false,
    metaKey: false,
    altKey: false,
    ...overrides,
  };
}

describe('SftpEditorModal keyboard navigation (WCAG 2.1.2)', () => {
  describe('resolveEditorTextareaKeyAction', () => {
    it('passes through Tab and Shift+Tab by default when tabIndentMode is false', () => {
      expect(
        resolveEditorTextareaKeyAction(keyEvent({ key: 'Tab' }), {
          effectiveReadOnly: false,
          tabIndentMode: false,
        }),
      ).toBe('passthrough');

      expect(
        resolveEditorTextareaKeyAction(keyEvent({ key: 'Tab', shiftKey: true }), {
          effectiveReadOnly: false,
          tabIndentMode: false,
        }),
      ).toBe('passthrough');
    });

    it('toggles tabIndentMode on Ctrl+M (case-insensitive) when editable', () => {
      expect(
        resolveEditorTextareaKeyAction(keyEvent({ key: 'm', ctrlKey: true }), {
          effectiveReadOnly: false,
          tabIndentMode: false,
        }),
      ).toBe('toggle-tab-indent');

      expect(
        resolveEditorTextareaKeyAction(keyEvent({ key: 'M', ctrlKey: true }), {
          effectiveReadOnly: false,
          tabIndentMode: true,
        }),
      ).toBe('toggle-tab-indent');
    });

    it('does not toggle tabIndentMode on Cmd+M, Alt+Ctrl+M, Ctrl+Shift+M, or in read-only mode', () => {
      expect(
        resolveEditorTextareaKeyAction(keyEvent({ key: 'm', metaKey: true }), {
          effectiveReadOnly: false,
          tabIndentMode: false,
        }),
      ).toBe('passthrough');

      expect(
        resolveEditorTextareaKeyAction(keyEvent({ key: 'm', ctrlKey: true, altKey: true }), {
          effectiveReadOnly: false,
          tabIndentMode: false,
        }),
      ).toBe('passthrough');

      expect(
        resolveEditorTextareaKeyAction(keyEvent({ key: 'm', ctrlKey: true, shiftKey: true }), {
          effectiveReadOnly: false,
          tabIndentMode: false,
        }),
      ).toBe('passthrough');

      expect(
        resolveEditorTextareaKeyAction(keyEvent({ key: 'm', ctrlKey: true }), {
          effectiveReadOnly: true,
          tabIndentMode: false,
        }),
      ).toBe('passthrough');
    });

    it('inserts spaces on unmodified Tab only when tabIndentMode is enabled and editable', () => {
      expect(
        resolveEditorTextareaKeyAction(keyEvent({ key: 'Tab' }), {
          effectiveReadOnly: false,
          tabIndentMode: true,
        }),
      ).toBe('insert-spaces');

      expect(
        resolveEditorTextareaKeyAction(keyEvent({ key: 'Tab' }), {
          effectiveReadOnly: true,
          tabIndentMode: true,
        }),
      ).toBe('passthrough');
    });

    it('never traps Shift+Tab or modifier+Tab even when tabIndentMode is enabled', () => {
      expect(
        resolveEditorTextareaKeyAction(keyEvent({ key: 'Tab', shiftKey: true }), {
          effectiveReadOnly: false,
          tabIndentMode: true,
        }),
      ).toBe('passthrough');

      expect(
        resolveEditorTextareaKeyAction(keyEvent({ key: 'Tab', ctrlKey: true }), {
          effectiveReadOnly: false,
          tabIndentMode: true,
        }),
      ).toBe('passthrough');

      expect(
        resolveEditorTextareaKeyAction(keyEvent({ key: 'Tab', metaKey: true }), {
          effectiveReadOnly: false,
          tabIndentMode: true,
        }),
      ).toBe('passthrough');

      expect(
        resolveEditorTextareaKeyAction(keyEvent({ key: 'Tab', altKey: true }), {
          effectiveReadOnly: false,
          tabIndentMode: true,
        }),
      ).toBe('passthrough');
    });
  });

  describe('resolveEditorWindowKeyAction', () => {
    it('releases textarea focus on Escape before closing the modal', () => {
      expect(
        resolveEditorWindowKeyAction(keyEvent({ key: 'Escape' }), {
          confirmDiscard: false,
          isTextareaFocused: true,
        }),
      ).toBe('release-editor-focus');
    });

    it('attempts to close the modal on Escape when focus is already outside the textarea', () => {
      expect(
        resolveEditorWindowKeyAction(keyEvent({ key: 'Escape' }), {
          confirmDiscard: false,
          isTextareaFocused: false,
        }),
      ).toBe('attempt-close');
    });

    it('dismisses the discard confirmation banner first on Escape regardless of focus', () => {
      expect(
        resolveEditorWindowKeyAction(keyEvent({ key: 'Escape' }), {
          confirmDiscard: true,
          isTextareaFocused: true,
        }),
      ).toBe('dismiss-discard');

      expect(
        resolveEditorWindowKeyAction(keyEvent({ key: 'Escape' }), {
          confirmDiscard: true,
          isTextareaFocused: false,
        }),
      ).toBe('dismiss-discard');
    });

    it('preserves Cmd+S and Ctrl+S save shortcuts', () => {
      expect(
        resolveEditorWindowKeyAction(keyEvent({ key: 's', metaKey: true }), {
          confirmDiscard: false,
          isTextareaFocused: true,
        }),
      ).toBe('save');

      expect(
        resolveEditorWindowKeyAction(keyEvent({ key: 'S', ctrlKey: true }), {
          confirmDiscard: false,
          isTextareaFocused: false,
        }),
      ).toBe('save');
    });
  });

  describe('insertTwoSpacesAtSelection', () => {
    it('inserts two spaces at the caret and advances the cursor by 2', () => {
      expect(insertTwoSpacesAtSelection('hello\nworld', 6, 6)).toEqual({
        nextDraft: 'hello\n  world',
        nextCursor: 8,
      });
    });

    it('replaces selected text with two spaces', () => {
      expect(insertTwoSpacesAtSelection('abcdef', 1, 4)).toEqual({
        nextDraft: 'a  ef',
        nextCursor: 3,
      });
    });
  });
});
