# Sandbox image notices and Opengrep source

`notices/` holds the licence and notice files the image installs under `/usr/share/doc`, with
`SHA256SUMS` pinning each file. `tool-smoke.sh` checks them in the built image.

## Opengrep source bundle

The image redistributes the Opengrep binary under LGPL-2.1. `opengrep-source-bundle.sh` builds and
verifies its complete corresponding source: the release tag archive plus an archive of every
submodule at the commit the tag pins, nested submodules included. `opengrep-source/MANIFEST` lists
each archive's repository, commit and SHA-256. The release publishes the bundle as an OCI artifact in
the image's own repository, tagged `opengrep-source-<version>`.

```
opengrep-source-bundle.sh check           pins agree with the image's Opengrep version
opengrep-source-bundle.sh pins            pins equal the tag's own submodule commits (reads upstream)
opengrep-source-bundle.sh build <dir>     download every pinned archive into a new <dir>
opengrep-source-bundle.sh verify <dir>    recheck a built bundle
```

`pins`, `build` and `verify` read the tag's trees from github.com. Set `OPENGREP_SOURCE_GIT_BASE` to
read from a mirror.

### Bundle directory rules

`build` and `verify` refuse a bundle directory that contains `..` or is a symbolic link. They also
refuse one whose path passes through a symbolic link at any level, because the archives would land
somewhere other than the path you named.

This includes a symlinked home directory. On a host where `/home` links to `/var/home`, a path such
as `/home/you/bundle` is refused. Pass the real path (`/var/home/you/bundle`) instead.
