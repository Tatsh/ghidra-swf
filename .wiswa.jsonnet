{
  uses_user_defaults: true,
  project_name: 'ghidra-swf',
  version: '0.0.0',
  keywords: ['actionscript', 'flash', 'ghidra', 'swf'],
  description: 'A Ghidra extension for viewing Adobe Flash files.',
  custom_project_badges: [
    {
      anchor: '[![Tests](https://github.com/Tatsh/mpv-netrc/actions/workflows/tests.yml/badge.svg)]',
      href: 'https://github.com/Tatsh/mpv-netrc/actions/workflows/tests.yml',
    },
    {
      anchor: '[![Coverage Status](https://coveralls.io/repos/github/Tatsh/mpv-netrc/badge.svg?branch=master)]',
      href: 'https://coveralls.io/github/Tatsh/mpv-netrc?branch=master',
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
