# Coding standards

These rules cover the Python in this repository. A name that comes from a library, such as a Tkinter method you override, keeps that library's spelling.

## Name things for what they are

- Don't use placeholder names such as `data`, `info`, `temp`, `obj`, or `val`, except for a variable that lives a few lines, such as a loop index.
- Spell words out. Write `buffer`, not `buf`. Well-known short forms such as `id`, `url`, `ui`, `io`, and units such as `hz` and `ms` are fine.
- Start boolean names with `is`, `has`, `can`, or `should`, such as `is_connected`.
- Start function names with a verb, such as `load_thumbnail()`. Use a property, not a `get_` method, for a getter.
- Name variables, functions, and modules in snake_case, types in PascalCase, constants in SCREAMING_SNAKE_CASE, and private members with a leading `_`.
- Give every magic number a named constant. `0` and `1` don't need one when they start a count, step a loop, or check for empty.
- End error type names in `Error`, such as `MalformedMessageError`.

## Give each file one job

- Name each file after the main thing it holds.
- Name each test file after the module it tests, such as `test_cipher.py`.

## Comment only the why

- Write a comment only for something the code can't show, such as a constraint or the reason for a non-obvious choice.
- Delete unused code instead of commenting it out.
- Give every `TODO` the issue that will finish it, such as `# TODO(#14): handle stereo input`.

## Let the formatter decide the layout

- Run `ruff format` on every file you changed before you commit.

## Handle errors

- Don't swallow an error. Handle it, or pass it up with context that says what failed.

## Add dependencies with care

- Name each new package in the pull request description, and say why it's needed.
