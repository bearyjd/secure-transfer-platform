# Versioned service images

`build.py` builds every final stage of `deploy/podman/Containerfile`, nine
today, on this machine, with Docker or with Podman, and tags them with a
version. The images stay in the engine's local store. For development, with
synthetic data only, like the [appliance](../podman/README.md) they come from.

## Build

Needs Linux, Python 3.11 or newer, and one of:

- **Podman** 5, rootless. All nine images were built this way once, with Podman
  5.7.0 on x86-64, on 2026-12-22.
- **Docker** with buildx and BuildKit. **This has not been run.** No Docker client
  was on the machine it was written on, so it was tested against a stand-in for
  `docker` only. Run it on a real Docker before relying on it.

```sh
make dev-deps                      # downloads the modules
podman pull "$(sed -n 's/^FROM \(.*\) AS build$/\1/p' deploy/podman/Containerfile)"
                                   # or docker pull: the one base image, pinned by digest
python3 -I -B deploy/release/build.py --engine podman --version 0.1.0 --dry-run
python3 -I -B deploy/release/build.py --engine podman --version 0.1.0
```

`--dry-run` prints the nine commands and does nothing else: no file is written,
no program is started. The first two steps above use the network. The build does
not download modules, and its steps run without a network. It stops when a
module or the base image is not there. Podman is told never to pull. Docker has
no such option; the base image is looked for first, and whether BuildKit still
asks a registry about it has not been seen.

Any valid tag will do as version, except `latest`. Nothing stops you from
building a version twice: the tag then names the later image. The sources are
those in the working tree, committed or not.

Exit status: 0 done, 2 refused or failed. If one image fails, the ones built
before it stay in the local store with their tag, and no manifest is written.

## Names

    ghcr.io/bearyjd/secure-transfer-platform/<target>:<version>

where the target is `control`, `source`, `gateway`, `receiver`, `promotion`,
`transferctl`, `demotool`, `opener` or `clapet`. `demotool` is for the
demonstration only. The owner confirmed these names, and local builds with both
engines, on 2026-12-22.

## What the engine is given

Copies made for one build under `~/.cache/stp-release/<engine>` (or
`$XDG_CACHE_HOME`), and removed after it:

- the **context**: what the Containerfile copies, only the kinds of file that a
  build reads, without tests and `testdata`, and `LICENSE` and
  `THIRD-PARTY-NOTICES.md` of the repository root when the Containerfile copies
  them;
- the **modules**: the packages those sources import and no others, from the
  cache that `make dev-deps` fills (`--module-cache` names another), mounted
  read-only. Docker gets them as the named BuildKit context `stp-modules`,
  Podman as a build volume.

A key or certificate file is not of a kind that is copied. A file that would be
copied and has a PEM private key or certificate, or an age secret key, in its
text stops the build. A PEM block is also found after header lines, or when its
whole lines are separate plain string literals, adjacent or joined by `+`. Other
forms of secret in a source file, such as a split age key, are not noticed.

The shared Containerfile is not changed. The engine reads a copy,
`generated/<engine>.Containerfile`, that differs in one step: it has no
`go mod verify`, and for Docker it has the mount of the modules. That command
needs whole modules, and the module of `age` holds published test keys. So
`build.py` compares each whole module that it copies from with its hash in
`go.sum`, before it leaves anything out, and stops if they differ.

## The manifest

`release-manifest.json` here (`--manifest` names another file) has the engine
and the version, and for each target the image, the tag and `local_image_id`.
That is the digest of the image's configuration. It is **not** the digest a
registry gives an image, which is that of the registry's manifest and is what
`image@sha256:...` takes; that one does not exist until an image is published.
Docker's containerd image store shows a manifest digest as the image's ID, so
there `docker image ls` can differ from this file. The file is not signed.

## Not published

Nothing here logs in to a registry or pushes to one, and no image has been
published. Publishing needs a separate approval by the owner; the names above
are not that approval. Still outstanding before then:

- **Rotation.** There is no rotation or revocation of keys and certificates
  (D-19, [KEYS-AND-CONFIG.md](../podman/KEYS-AND-CONFIG.md)).
- **Notices.** Anything distributed needs this project's license and the notices
  of the third-party code compiled into it. An image has them only if its final
  stage in the Containerfile copies `LICENSE` and `THIRD-PARTY-NOTICES.md`, and
  no person has reviewed them for distribution (`docs/ROADMAP.md`).

## Tests

```sh
python3 -I -B -m unittest discover deploy/release/tests
```

No engine and no network. `make verify` runs them too.
