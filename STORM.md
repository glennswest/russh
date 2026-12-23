# The storm branch

`storm` is upstream `v0.64.1` (`e5d80a07dc554480b6ea3b2e14adfc190407b627`) with our changes as commits. It is the SSH library of [glennswest/narrowd](https://github.com/glennswest/narrowd), whose `storm` branch names one commit of this one. [stormshell-admin](https://github.com/glennswest/stormshell-admin) builds and tests both.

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
cargo test --locked -p russh --no-default-features --features ring,rsa --lib --test test_kex_shared_secret
```

`Cargo.lock` is committed on this branch, although upstream ignores it, so that the tests build the same dependencies each time.
