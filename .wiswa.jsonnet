{
  uses_user_defaults: true,
  project_name: 'ghidra-swf',
  version: '0.0.0',
  keywords: ['actionscript', 'flash', 'ghidra', 'swf'],
  description: 'A Ghidra extension for viewing Adobe Flash files.',
  custom_project_badges: [
    {
      anchor: '[![Tests](https://github.com/Tatsh/ghidra-swf/actions/workflows/tests.yml/badge.svg)]',
      href: 'https://github.com/Tatsh/ghidra-swf/actions/workflows/tests.yml',
    },
  ],
  license: 'MIT',
  project_type: 'other',
  want_codeql: false,
  want_tests: false,
  gitignore+: [
    '*.sla',
    '*.swf',
    '*.zip',
    '.gradle/',
    '/.claude/scheduled_tasks.*',
    '/build/',
    '/refs/',
  ],
  prettierignore+: [
    '*.gradle',
    '*.java',
  ],
}
