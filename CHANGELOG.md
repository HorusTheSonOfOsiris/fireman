# CHANGELOG

<!-- version list -->

## v0.7.0 (2026-12-29)

### Bug Fixes

- **devcontainer**: Make managed settings readable by non-root users
  ([#62](https://github.com/HorusTheSonOfOsiris/fireman/pull/62),
  [`1187d94`](https://github.com/HorusTheSonOfOsiris/fireman/commit/1187d944b114174cee01778aea161532b7140a25))

- **store**: Close every SQLite connection when its session ends
  ([#57](https://github.com/HorusTheSonOfOsiris/fireman/pull/57),
  [`e173538`](https://github.com/HorusTheSonOfOsiris/fireman/commit/e17353885814a8f451064f5712a65c15814dfa92))

- **store**: Fireman can be executed as module and upgrade only outdated databases
  ([#61](https://github.com/HorusTheSonOfOsiris/fireman/pull/61),
  [`9ac3a02`](https://github.com/HorusTheSonOfOsiris/fireman/commit/9ac3a0272a9b3a785943431c86751750b8a93f58))

### Build System

- **devcontainer**: Add a hardened dev container
  ([#60](https://github.com/HorusTheSonOfOsiris/fireman/pull/60),
  [`3bc1fa1`](https://github.com/HorusTheSonOfOsiris/fireman/commit/3bc1fa1b2eb8723f7344ebee2fb8a4aac96604f3))

### Continuous Integration

- Run the tests on free-threaded Python 3.14t and 3.15t
  ([#52](https://github.com/HorusTheSonOfOsiris/fireman/pull/52),
  [`32f83f5`](https://github.com/HorusTheSonOfOsiris/fireman/commit/32f83f5336f51b7ee30c6574e98cec641f22c7f3))

- **docs**: Publish the site on release tags, not on every merge
  ([#56](https://github.com/HorusTheSonOfOsiris/fireman/pull/56),
  [`21bac1b`](https://github.com/HorusTheSonOfOsiris/fireman/commit/21bac1b385382a6a1fe3f9de16e8b5629da90877))

### Documentation

- Help search engines find and describe the docs
  ([#53](https://github.com/HorusTheSonOfOsiris/fireman/pull/53),
  [`1675dce`](https://github.com/HorusTheSonOfOsiris/fireman/commit/1675dcef93e3c8e30764d733f883add23b5ae144))

- Verify the site for Google Search Console
  ([#54](https://github.com/HorusTheSonOfOsiris/fireman/pull/54),
  [`ce3e2e2`](https://github.com/HorusTheSonOfOsiris/fireman/commit/ce3e2e262aba0a8982b8a73913e8a48a40d93209))

### Features

- **cli**: Page tall tables, wrap long cells and add --no-style
  ([#55](https://github.com/HorusTheSonOfOsiris/fireman/pull/55),
  [`ef85eb0`](https://github.com/HorusTheSonOfOsiris/fireman/commit/ef85eb0fb9c9d7b11be3fc7d072e834b20ff2a9d))


## v0.6.0 (2026-12-19)

### Bug Fixes

- **load**: Report unreadable values, and generate the API reference from docstrings
  ([#48](https://github.com/HorusTheSonOfOsiris/fireman/pull/48),
  [`f143d0e`](https://github.com/HorusTheSonOfOsiris/fireman/commit/f143d0ef5a351786638e38c6c487c9ab89285444))

- **logging**: Keep the library quiet unless structlog is configured
  ([#51](https://github.com/HorusTheSonOfOsiris/fireman/pull/51),
  [`3eb3361`](https://github.com/HorusTheSonOfOsiris/fireman/commit/3eb3361f21e2b6235265dff41dbf62acbd6b1f47))

### Documentation

- Link the API reference to its source with viewcode
  ([#50](https://github.com/HorusTheSonOfOsiris/fireman/pull/50),
  [`6f36c50`](https://github.com/HorusTheSonOfOsiris/fireman/commit/6f36c50fdd21526fa8cfb5b52a17b1cc48b84daa))

### Features

- **covered**: Check a request end to end with --path
  ([#47](https://github.com/HorusTheSonOfOsiris/fireman/pull/47),
  [`8d5d7e0`](https://github.com/HorusTheSonOfOsiris/fireman/commit/8d5d7e07f9f572e540e136b1198960981c1549e0))


## v0.5.0 (2026-12-16)

### Chores

- **deps**: Bump the python group across 1 directory with 7 updates
  ([#29](https://github.com/HorusTheSonOfOsiris/fireman/pull/29),
  [`921b73f`](https://github.com/HorusTheSonOfOsiris/fireman/commit/921b73fb89323fdb03ac4f63af99841fc690266f))

- **deps**: Update the lock file ([#41](https://github.com/HorusTheSonOfOsiris/fireman/pull/41),
  [`424ea0f`](https://github.com/HorusTheSonOfOsiris/fireman/commit/424ea0fde5388198a8ddc75394933cf75e19e7fe))

### Continuous Integration

- Clean up docs previews with the pull_request trigger
  ([#44](https://github.com/HorusTheSonOfOsiris/fireman/pull/44),
  [`aad53e1`](https://github.com/HorusTheSonOfOsiris/fireman/commit/aad53e14d907cee22215af80f3383cff660d268c))

- Make releases manual ([#23](https://github.com/HorusTheSonOfOsiris/fireman/pull/23),
  [`e770300`](https://github.com/HorusTheSonOfOsiris/fireman/commit/e77030071a4b90c55e1a421093d5994dbc3cb88f))

- **deps**: Bump astral-sh/setup-uv from 10.4.0 to 10.4.2 in the actions group
  ([#28](https://github.com/HorusTheSonOfOsiris/fireman/pull/28),
  [`34e80b8`](https://github.com/HorusTheSonOfOsiris/fireman/commit/34e80b841d98a41ceed615f38e100ce55f61de35))

### Documentation

- Show the README findings as a Markdown table
  ([#40](https://github.com/HorusTheSonOfOsiris/fireman/pull/40),
  [`22c9c20`](https://github.com/HorusTheSonOfOsiris/fireman/commit/22c9c209e5aae0c7a5576cd801b08b10de7218f2))

### Features

- Show load problems as a table, JSON or YAML
  ([#39](https://github.com/HorusTheSonOfOsiris/fireman/pull/39),
  [`48a5641`](https://github.com/HorusTheSonOfOsiris/fireman/commit/48a564127493ffcbeb3792ba62f510d5f57e4c77))

- **load**: Make the limits and a CSV row reader public
  ([#42](https://github.com/HorusTheSonOfOsiris/fireman/pull/42),
  [`da4c8eb`](https://github.com/HorusTheSonOfOsiris/fireman/commit/da4c8eb1846e8391b32b097717dff47334849f59))

- **model**: Set the default action on each policy
  ([#43](https://github.com/HorusTheSonOfOsiris/fireman/pull/43),
  [`dc428f9`](https://github.com/HorusTheSonOfOsiris/fireman/commit/dc428f9c88687e701c0a451e0635073f4c5ce58b))


## v0.4.0 (2026-12-03)

### Documentation

- Help search engines find Fireman by the problems it solves
  ([#20](https://github.com/HorusTheSonOfOsiris/fireman/pull/20),
  [`3cdb7c1`](https://github.com/HorusTheSonOfOsiris/fireman/commit/3cdb7c190d9b8bed3e0506260fde893c566135e3))

### Features

- Match source ports and raise the member limit to 512
  ([#21](https://github.com/HorusTheSonOfOsiris/fireman/pull/21),
  [`d6d2d3f`](https://github.com/HorusTheSonOfOsiris/fireman/commit/d6d2d3f4961d9a7d9688258b635426ec735b1da5))


## v0.3.0 (2026-12-02)

### Features

- **command**: Add list firewalls, policies and rules
  ([#18](https://github.com/HorusTheSonOfOsiris/fireman/pull/18),
  [`a1dbf39`](https://github.com/HorusTheSonOfOsiris/fireman/commit/a1dbf395198c4f809926430559a764486c0bd7e6))


## v0.2.0 (2026-12-02)

### Chores

- Slim CLAUDE.md down to conventions and gotchas
  ([#6](https://github.com/HorusTheSonOfOsiris/fireman/pull/6),
  [`390df86`](https://github.com/HorusTheSonOfOsiris/fireman/commit/390df867c2e9c8e6a6c96e5ad3e83f355a50daf2))

### Continuous Integration

- Add no-commit-to-branch hook to built-in hooks
  ([#3](https://github.com/HorusTheSonOfOsiris/fireman/pull/3),
  [`1aa87aa`](https://github.com/HorusTheSonOfOsiris/fireman/commit/1aa87aa3b5f698cf55a337cc933aa92f2539493d))

### Documentation

- Add dalmatian logo ([#4](https://github.com/HorusTheSonOfOsiris/fireman/pull/4),
  [`d229187`](https://github.com/HorusTheSonOfOsiris/fireman/commit/d229187fcfba565da90fccfa5e15d12ce7197113))

- State Python 3.12 as the minimum version
  ([#5](https://github.com/HorusTheSonOfOsiris/fireman/pull/5),
  [`be4569b`](https://github.com/HorusTheSonOfOsiris/fireman/commit/be4569bd1a38e7d84c416d4a20c756b6361fdfc7))

### Features

- **logging**: Add structlog logging and --log-level
  ([#17](https://github.com/HorusTheSonOfOsiris/fireman/pull/17),
  [`14e0f9f`](https://github.com/HorusTheSonOfOsiris/fireman/commit/14e0f9f79f7cdcfffdadc1b47529443e3826cc66))


## v0.1.1 (2026-11-29)

### Bug Fixes

- Set package author email ([#2](https://github.com/HorusTheSonOfOsiris/fireman/pull/2),
  [`d912d6c`](https://github.com/HorusTheSonOfOsiris/fireman/commit/d912d6c3f9fb83be4742d9c0f8e9989a84d5fca4))


## v0.1.0 (2026-11-29)

- Initial Release
