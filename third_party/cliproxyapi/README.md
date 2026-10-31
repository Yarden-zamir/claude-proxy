# CLIProxyAPI upstream

The current installations use CLIProxyAPI v8.0.48, whose `v8.0.48` tag points to commit
`dbb706215a3afd2f0ea3c96482d4233856466caa` in `router-for-me/CLIProxyAPI`. The hashes of the official release
archives are in `checksums-v8.0.48.txt`; verify an archive against that file before extracting it. These hashes pin
the bytes to the reviewed release, not to a separate signature by the upstream author.

For Claude sign-in, build the pinned source after applying `claude-loopback.patch`. The patch only changes the Claude
OAuth callback and its port check to bind `127.0.0.1`; it is not needed by the long-running proxy process. The local
callback still needs a secure browser connection to the same machine. Do not put authorization codes or tokens into
this repository or send them through chat.

After checking out the pinned commit, apply the patch with `git apply --unidiff-zero /path/to/claude-loopback.patch`.
It has zero context lines, so check the commit first and do not apply it to an unverified upstream version.

The included `LICENSE` is the upstream MIT license. CLIProxyAPI is a separate third-party project; this repository does
not include its source or release binaries.
