<!-- Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE. -->
# recon-chromium.json

Seccomp profile for the Docker agent container. Chromium's own sandbox needs user namespaces,
which Docker's default profile allows only with `CAP_SYS_ADMIN`. The container drops every
capability, so the profile adds exactly three rules and changes nothing else.

Base: `seccomp/default.json` from `github.com/moby/profiles` at commit
`9ee3204f0d0cfa19ca2c6a7b0fcf5a2b353954ae` (Apache-2.0, see NOTICE).

Added, for `amd64` and `arm64` only:

| Call | Rule |
| --- | --- |
| `clone` | allowed when `CLONE_NEWNS`, `CLONE_NEWCGROUP` and `CLONE_NEWTIME` are clear |
| `unshare` | allowed only for `CLONE_NEWUSER`, `NEWPID`, `NEWNET`, `NEWIPC` and `NEWUTS` |
| `chroot` | allowed |

Each was required: Chromium fails with "No usable sandbox" without `clone` and `unshare`, and the
zygote exits without `chroot`. `clone3` stays `ENOSYS` (its flags sit behind a pointer a filter
cannot read), and `mount`, `setns` and `pivot_root` stay refused. The loader in
`strix/runtime/docker_client.py` checks the shape, then refuses any profile whose canonical
sha256 differs from the reviewed one. Edit the profile and re-pin `_SECCOMP_PROFILE_SHA256` together.
Extended POSIX ACLs on the Chromium launcher path are not supported.
