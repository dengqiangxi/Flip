import tsParser from '@typescript-eslint/parser';
import jsxA11y from 'eslint-plugin-jsx-a11y';

export default [
  {
    files: ['src/components/**/*.{ts,tsx}'],
    linterOptions: {
      reportUnusedDisableDirectives: 'off',
    },
    languageOptions: {
      parser: tsParser,
      parserOptions: {
        ecmaVersion: 'latest',
        sourceType: 'module',
        ecmaFeatures: {
          jsx: true,
        },
      },
    },
    plugins: {
      'jsx-a11y': jsxA11y,
      'react-hooks': {
        rules: {
          'exhaustive-deps': {
            create: () => ({}),
          },
        },
      },
    },
    rules: {
      'jsx-a11y/label-has-associated-control': [
        'error',
        {
          controlComponents: ['Switch', 'Segmented'],
          assert: 'either',
          depth: 4,
        },
      ],
      'jsx-a11y/control-has-associated-label': [
        'error',
        {
          controlComponents: ['Switch', 'IconButton'],
          labelAttributes: ['ariaLabel', 'ariaLabelledBy', 'label'],
          ignoreElements: ['audio', 'canvas', 'datalist', 'embed', 'input', 'option', 'textarea', 'tr', 'video'],
          ignoreRoles: [
            'grid',
            'listbox',
            'menu',
            'menubar',
            'radiogroup',
            'row',
            'tablist',
            'toolbar',
            'tree',
            'treegrid',
          ],
          depth: 4,
        },
      ],
    },
  },
];
