# keyjar

A minimal CLI stash for API keys and small secrets, built for shells and scripts
rather than logins. Unix only.

## Install

```bash
# Straight from GitHub:
cargo install --locked --git https://github.com/eljpsm/keyjar

# With Nix:
nix run github:eljpsm/keyjar

# From a clone (installs to ~/.cargo/bin):
make install
```

Prebuilt Linux binaries are on the [releases
page](https://github.com/eljpsm/keyjar/releases).

## Usage

```bash
# Set a value.
keyjar set openai               # prompts, input hidden

# Set a nested value.
keyjar set work/aws-access-key  # names nest with /

# Set a value with more than one line.
keyjar set -m tls/key < key.pem

# Get a value.
keyjar get openai
# Show a value.
keyjar show openai
# List values.
keyjar ls work

# Remove a value.
keyjar rm openai
# Rename a value.
keyjar mv openai work/openai
# Edit a value.
keyjar edit personal/notes

# Inject environment variables.
eval "$(keyjar env work)"       # exports AWS_ACCESS_KEY=...
# Run a command with injected environment variables.
keyjar run work -- terraform plan

# Rotate to a fresh key, re-encrypting every entry.
keyjar rekey
```

| Exit code | Description                                                    |
| --------- | -------------------------------------------------------------- |
| `0`       | Success.                                                       |
| `1`       | Runtime error (missing entry, wrong identity, failed decrypt). |
| `2`       | Usage error (invalid name or arguments).                       |

`run` replaces itself with the command, so its exit code and signals are the
command's own. `get` prints no trailing newline and refuses a terminal; use
`show` to read a value yourself.

`env` and `run` uppercase each name into a variable and replace anything else
with `_`. A prefix is stripped first, so `work/aws-access-key` becomes
`AWS_ACCESS_KEY` under `keyjar env work` and `WORK_AWS_ACCESS_KEY` without one.
A prefix that matches no entry is an error.

Shells reserve some variable names and may ignore an `eval` that sets them, such
as `USERNAME` in zsh. `run` is not affected.

## Storage

Entries are individual [age](https://age-encryption.org) encrypted files under
`$XDG_DATA_HOME/keyjar` (override with `KEYJAR_STORE` or `--store`). The key is
generated on first use at `$XDG_CONFIG_HOME/keyjar/identity` (override with
`KEYJAR_IDENTITY`). New keys are post-quantum (`AGE-SECRET-KEY-PQ-1...`).

It is a standard age identity, so `age -d -i ~/.config/keyjar/identity FILE.age`
also works with an age or rage release that supports post-quantum keys. A store
belongs to the identity that first wrote to it. Copy the directory whole to move
or back it up.

> [!WARNING]
> Secret values are encrypted. Entry names, directory structure, file sizes, and
> change history are not.

Back up the identity too, somewhere other than the store copy. Without it a copy
cannot be opened.

Link the whole store directory if you keep it elsewhere, not parts of it. Do not
put one store inside another.

### Editing

`edit` hands the editor a decrypted temporary file and deletes it afterwards,
unless saving fails. Closing the terminal while the editor is open leaves that
file in `$XDG_RUNTIME_DIR`, or in the system temp directory when that is unset.
The editor may also keep its own copy of the text, for example in a swap or
history file. Turn those off in `EDITOR` if that matters to you.

### Re-encryption

`rekey` re-encrypts the store to a fresh key of the kind keyjar currently
creates, and keeps the previous key at `identity.old`. The identity is shared
across stores, so other stores stay on `identity.old`. Run
`keyjar --store DIR rekey` in each of them to move it onto the current identity,
then delete `identity.old`. Copies of a store made before the `rekey` still need
the old key, so back it up first if you have any.

An interrupted `rekey` finishes when run again. Only one `rekey` runs at a time.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
