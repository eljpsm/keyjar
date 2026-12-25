# keyjar

A minimal CLI stash for API keys and small secrets, built for shells and scripts
rather than logins. Unix only.

## Install

```bash
# Straight from GitHub:
cargo install --locked --git https://github.com/eljpsm/keyjar

# With Nix:
nix profile add github:eljpsm/keyjar

# From a clone (installs to ~/.cargo/bin):
make install
```

Prebuilt Linux binaries are on the [releases
page](https://github.com/eljpsm/keyjar/releases).

## Usage

```bash
keyjar set openai                # prompts, input hidden
keyjar set work/aws-access-key   # names nest with /
keyjar set -m tls/key < key.pem  # more than one line

keyjar get openai                # for scripts, no trailing newline
keyjar show openai               # for reading in a terminal
keyjar ls work
keyjar edit openai
keyjar mv openai work/openai
keyjar rm openai
```

Use secrets as environment variables:

```bash
# For one command.
keyjar run work -- terraform plan

# For the whole shell.
eval "$(keyjar env work)"
```

Both turn `work/aws-access-key` into `AWS_ACCESS_KEY`.

| Exit code | Description                                                    |
| --------- | -------------------------------------------------------------- |
| `0`       | Success.                                                       |
| `1`       | Runtime error (missing entry, wrong identity, failed decrypt). |
| `2`       | Usage error (invalid name or arguments).                       |

## Storage

Each entry is its own [age](https://age-encryption.org) encrypted file. The key
that opens them, the identity, is made on first use.

```mermaid
flowchart TD
    Set["keyjar set<br>work/aws-access-key"] --> Encrypt["Encrypt"]
    Identity(["Identity"]) --> Encrypt
    Encrypt --> Entry[("Store<br>work/aws-access-key.age")]
    Entry --> Decrypt["Decrypt"]
    Identity --> Decrypt
    Decrypt -- get, show --> Value["The value"]
    Decrypt -- run --> Command["AWS_ACCESS_KEY<br>for one command"]
    Decrypt -- env --> Shell["AWS_ACCESS_KEY<br>for the whole shell"]
```

| What     | Where                              | Change with                 |
| -------- | ---------------------------------- | --------------------------- |
| Entries  | `$XDG_DATA_HOME/keyjar`            | `KEYJAR_STORE` or `--store` |
| Identity | `$XDG_CONFIG_HOME/keyjar/identity` | `KEYJAR_IDENTITY`           |

Back up both, in separate places. Without the identity, the entries cannot be
opened.

> [!WARNING]
> Only the values are encrypted. Entry names, file sizes and change history are
> not.

`keyjar rekey` moves every entry to a new identity and keeps the old one as
`identity.old`. Other stores and older backups still need the old one.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
