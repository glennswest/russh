# The storm branch

`storm` is upstream `v0.66.2` (`783e717f416b0d57b4d85ffb64de6853fb519634`) with our changes as commits. It began at `v0.64.1`. It is the SSH library of [glennswest/narrowd](https://github.com/glennswest/narrowd), whose `storm` branch names one commit of this one. [stormshell-admin](https://github.com/glennswest/stormshell-admin) builds and tests both.

`main` and the other branches are upstream's and are not built.

## Taking an upstream change

Only a reviewed merge brings upstream code in:

1. Fetch the upstream commit or tag, and read the whole diff from the last upstream commit taken. Read key exchange, ciphers, packet parsing, authentication and key decoding line by line, and each new or changed dependency in `Cargo.lock`.
2. Merge it with `git merge --no-ff`. Never fast-forward, rebase or force-push `storm`.
3. In the merge message, name the upstream commits taken and what was checked.
4. Run the tests below, then point narrowd's `storm` branch at the merge commit, and stormshell-admin at that narrowd commit. Its build has to pass, with `test/narrowd.py`, before the merge is used.

`russh`, `russh-cryptovec`, `russh-util` and `pageant` come from this tree, never from crates.io.

## Tests

```bash
cargo test --locked -p russh --no-default-features --lib --tests --features \
    ring,cipher-aes-ctr,cipher-aes-gcm,kex-dh,kex-ecdh,kex-mlkem,key-ecdsa,key-encryption,key-rsa
```

These are the features that narrowd and the clients use between them. Since 0.66 each algorithm is a feature: with `default-features = false`, one that is not named is not there, without a warning.

`Cargo.lock` is upstream's.

## Where we differ on purpose

- Logins that sign with SHA-1 (`ssh-rsa`) are refused before the handler sees them.
- The session never waits for the consumer of a channel, and gives window for the data that it took (`src/channels/queue.rs`). Upstream has its own way since 0.67.
