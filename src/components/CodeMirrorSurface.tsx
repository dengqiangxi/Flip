import React, { useEffect, useRef } from 'react';
import { Compartment, EditorState, type Extension } from '@codemirror/state';
import {
  EditorView,
  drawSelection,
  highlightActiveLine,
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
} from '@codemirror/view';
import { defaultKeymap, history, historyKeymap } from '@codemirror/commands';
import {
  StreamLanguage,
  bracketMatching,
  defaultHighlightStyle,
  foldGutter,
  indentOnInput,
  syntaxHighlighting,
} from '@codemirror/language';
import { highlightSelectionMatches, searchKeymap } from '@codemirror/search';
import { json } from '@codemirror/lang-json';
import { yaml } from '@codemirror/lang-yaml';
import { javascript } from '@codemirror/lang-javascript';
import { python } from '@codemirror/lang-python';
import { rust } from '@codemirror/lang-rust';
import { sql } from '@codemirror/lang-sql';
import { xml } from '@codemirror/lang-xml';
import { markdown } from '@codemirror/lang-markdown';
import { shell } from '@codemirror/legacy-modes/mode/shell';
import { toml } from '@codemirror/legacy-modes/mode/toml';
import { nginx } from '@codemirror/legacy-modes/mode/nginx';
import { dockerFile } from '@codemirror/legacy-modes/mode/dockerfile';
import { properties } from '@codemirror/legacy-modes/mode/properties';

export interface CodeMirrorSurfaceProps {
  value: string;
  filePath: string;
  ariaLabel: string;
  ariaDescribedBy?: string;
  readOnly: boolean;
  wordWrap: boolean;
  tabIndentMode: boolean;
  initialLine?: number | null;
  initialCol?: number | null;
  onChange: (nextValue: string) => void;
  onToggleTabIndent: () => void;
  onSaveRequest: () => void;
  onReleaseFocus: () => void;
}

function resolveLanguageExtension(filePath: string): Extension {
  const name = filePath.split('/').pop()?.toLowerCase() ?? '';
  if (name === 'dockerfile' || name.startsWith('dockerfile.')) {
    return StreamLanguage.define(dockerFile);
  }
  if (name.endsWith('.json') || name.endsWith('.jsonc')) return json();
  if (name.endsWith('.yml') || name.endsWith('.yaml')) return yaml();
  if (name.endsWith('.ts') || name.endsWith('.tsx')) {
    return javascript({ typescript: true, jsx: name.endsWith('.tsx') });
  }
  if (name.endsWith('.js') || name.endsWith('.jsx') || name.endsWith('.mjs') || name.endsWith('.cjs')) {
    return javascript({ jsx: name.endsWith('.jsx') });
  }
  if (name.endsWith('.py')) return python();
  if (name.endsWith('.rs')) return rust();
  if (name.endsWith('.sql')) return sql();
  if (name.endsWith('.xml') || name.endsWith('.html') || name.endsWith('.svg') || name.endsWith('.plist')) {
    return xml();
  }
  if (name.endsWith('.md') || name.endsWith('.markdown')) return markdown();
  if (name.endsWith('.sh') || name.endsWith('.bash') || name.endsWith('.zsh') || name === 'makefile') {
    return StreamLanguage.define(shell);
  }
  if (name.endsWith('.toml')) return StreamLanguage.define(toml);
  if (name.includes('nginx') || name.endsWith('.conf')) return StreamLanguage.define(nginx);
  if (name.endsWith('.ini') || name.endsWith('.cfg') || name.endsWith('.env') || name.startsWith('.env')) {
    return StreamLanguage.define(properties);
  }
  return [];
}

const flipEditorTheme = EditorView.theme({
  '&': {
    height: '100%',
    width: '100%',
    backgroundColor: 'var(--ui-bg, #0d1017)',
    color: 'var(--ui-fg, #e6edf3)',
    fontFamily: 'SF Mono, Menlo, Monaco, Consolas, monospace',
    fontSize: '12.5px',
  },
  '.cm-scroller': {
    overflow: 'auto',
    fontFamily: 'inherit',
    lineHeight: '1.55',
  },
  '.cm-content': {
    caretColor: 'var(--ui-accent, #60a5fa)',
    padding: '8px 0',
  },
  '.cm-gutters': {
    backgroundColor: 'var(--ui-bg-elevated, var(--ui-bg, #0d1017))',
    color: 'var(--ui-muted, #7d8590)',
    borderRight: '1px solid var(--ui-border, rgba(255,255,255,0.08))',
    userSelect: 'none',
  },
  '.cm-activeLine': {
    backgroundColor: 'rgba(128, 128, 128, 0.09)',
  },
  '.cm-activeLineGutter': {
    backgroundColor: 'rgba(128, 128, 128, 0.14)',
    color: 'var(--ui-fg, #e6edf3)',
  },
  '&.cm-focused .cm-selectionBackground, .cm-selectionBackground': {
    backgroundColor: 'rgba(96, 165, 250, 0.25)',
  },
  '.cm-panels': {
    backgroundColor: 'var(--ui-bg-elevated, #161b22)',
    color: 'var(--ui-fg, #e6edf3)',
    borderColor: 'var(--ui-border, rgba(255,255,255,0.1))',
  },
});

const CodeMirrorSurface: React.FC<CodeMirrorSurfaceProps> = ({
  value,
  filePath,
  ariaLabel,
  ariaDescribedBy,
  readOnly,
  wordWrap,
  tabIndentMode,
  initialLine = null,
  initialCol = null,
  onChange,
  onToggleTabIndent,
  onSaveRequest,
  onReleaseFocus,
}) => {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  const callbacksRef = useRef({
    onChange,
    onToggleTabIndent,
    onSaveRequest,
    onReleaseFocus,
    readOnly,
    tabIndentMode,
  });
  callbacksRef.current = {
    onChange,
    onToggleTabIndent,
    onSaveRequest,
    onReleaseFocus,
    readOnly,
    tabIndentMode,
  };

  const compartmentsRef = useRef({
    lang: new Compartment(),
    readOnly: new Compartment(),
    wrap: new Compartment(),
    a11y: new Compartment(),
  });
  const jumpedRef = useRef(false);
  // Seed a single editor. Subsequent prop changes update compartments without losing undo history.
  const initial = useRef({ value, filePath, ariaLabel, ariaDescribedBy, readOnly, wordWrap, initialLine, initialCol });


  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    const comps = compartmentsRef.current;
    const { value, filePath, ariaLabel, ariaDescribedBy, readOnly, wordWrap, initialLine, initialCol } = initial.current;

    const customKeys = keymap.of([
      {
        key: 'Mod-s',
        run: () => {
          callbacksRef.current.onSaveRequest();
          return true;
        },
      },
      {
        key: 'Ctrl-m',
        run: () => {
          if (!callbacksRef.current.readOnly) {
            callbacksRef.current.onToggleTabIndent();
            return true;
          }
          return false;
        },
      },
      {
        key: 'Tab',
        run: (view) => {
          if (!callbacksRef.current.readOnly && callbacksRef.current.tabIndentMode) {
            view.dispatch(view.state.replaceSelection('  '));
            return true;
          }
          return false;
        },
      },
      {
        key: 'Escape',
        run: () => {
          callbacksRef.current.onReleaseFocus();
          return true;
        },
      },
    ]);

    const state = EditorState.create({
      doc: value,
      extensions: [
        lineNumbers(),
        foldGutter(),
        highlightActiveLineGutter(),
        highlightActiveLine(),
        drawSelection(),
        history(),
        indentOnInput(),
        bracketMatching(),
        highlightSelectionMatches(),
        syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
        flipEditorTheme,
        customKeys,
        keymap.of([...defaultKeymap, ...historyKeymap, ...searchKeymap]),
        comps.lang.of(resolveLanguageExtension(filePath)),
        comps.readOnly.of([EditorState.readOnly.of(readOnly), EditorView.editable.of(!readOnly)]),
        comps.wrap.of(wordWrap ? EditorView.lineWrapping : []),
        comps.a11y.of(
          EditorView.contentAttributes.of({
            'aria-label': ariaLabel,
            ...(ariaDescribedBy ? { 'aria-describedby': ariaDescribedBy } : {}),
          }),
        ),
        EditorView.updateListener.of((update) => {
          if (update.docChanged) {
            callbacksRef.current.onChange(update.state.doc.toString());
          }
        }),
      ],
    });

    const view = new EditorView({ state, parent: host });
    viewRef.current = view;

    if (!jumpedRef.current && initialLine && initialLine >= 1) {
      jumpedRef.current = true;
      const lineNum = Math.min(initialLine, view.state.doc.lines);
      const line = view.state.doc.line(lineNum);
      const colOffset = initialCol && initialCol > 1 ? Math.min(line.length, initialCol - 1) : 0;
      const anchor = line.from + colOffset;
      view.dispatch({
        selection: { anchor, head: line.to },
        effects: EditorView.scrollIntoView(anchor, { y: 'center' }),
      });
    }
    view.focus();

    return () => {
      view.destroy();
      viewRef.current = null;
    };
  }, []);

  useEffect(() => {
    viewRef.current?.dispatch({
      effects: compartmentsRef.current.a11y.reconfigure(EditorView.contentAttributes.of({
        'aria-label': ariaLabel,
        ...(ariaDescribedBy ? { 'aria-describedby': ariaDescribedBy } : {}),
      })),
    });
  }, [ariaLabel, ariaDescribedBy]);

  // Sync external value updates (e.g. reload from remote) without recreating EditorView
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const current = view.state.doc.toString();
    if (current !== value) {
      view.dispatch({
        changes: { from: 0, to: current.length, insert: value },
      });
    }
  }, [value]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: compartmentsRef.current.lang.reconfigure(resolveLanguageExtension(filePath)),
    });
  }, [filePath]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: compartmentsRef.current.readOnly.reconfigure([
        EditorState.readOnly.of(readOnly),
        EditorView.editable.of(!readOnly),
      ]),
    });
  }, [readOnly]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: compartmentsRef.current.wrap.reconfigure(wordWrap ? EditorView.lineWrapping : []),
    });
  }, [wordWrap]);

  return <div ref={hostRef} className="sftp-cm-host" style={{ height: '100%', width: '100%' }} />;
};

export default CodeMirrorSurface;
