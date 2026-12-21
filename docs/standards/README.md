# coding standards

these rules cover the Python in this repository. a name that comes from a library, such as a Tkinter method you override, keeps that library's spelling.

## name things for what they are

- don't use placeholder names such as `data`, `info`, `temp`, `obj`, or `val`, except for a variable that lives a few lines, such as a loop index.
- spell words out. write `buffer`, not `buf`. well-known short forms such as `id`, `url`, `ui`, `io`, and units such as `hz` and `ms` are fine.
- start boolean names with `is`, `has`, `can`, or `should`, such as `is_connected`.
- start function names with a verb, such as `load_thumbnail()`. use a property, not a `get_` method, for a getter.
- name variables, functions, and modules in snake_case, types in PascalCase, constants in SCREAMING_SNAKE_CASE, and private members with a leading `_`.
- give every magic number a named constant. `0` and `1` don't need one when they start a count, step a loop, or check for empty.
- end error type names in `Error`, such as `MalformedMessageError`.

## give each file one job

- name each file after the main thing it holds.
- name each test file after the module it tests, such as `test_cipher.py`.

## comment only the why

- write a comment only for something the code can't show, such as a constraint or the reason for a non-obvious choice.
- delete unused code instead of commenting it out.
- give every `TODO` the issue that will finish it, such as `# TODO(#14): handle stereo input`.

## let the formatter decide the layout

- run `ruff format` on every file you changed before you commit.

## handle errors

- don't swallow an error. handle it, or pass it up with context that says what failed.

## add dependencies with care

- name each new package in its issue, and say why it's needed.
