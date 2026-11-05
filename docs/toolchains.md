# Toolchain images and the egress-limited sandbox

`docker/toolchains/{maven,rust,php,ruby,dotnet,meteor}.Dockerfile` - one image per ecosystem (pinned base tags; `build.sh` records image ids in `IMAGES.lock`; pin by digest in CI).
Python, npm, yarn and Go ran with the local sandbox in the testbed run. Images run as an unprivileged uid, read-only root, all capabilities dropped, no cloud/git credentials, and are intended to run later as on-demand Fargate tasks (scale to zero). **Nothing was deployed and no AWS call was made.**

`DockerSandbox` (first real run in this iteration): `--network remediation-sandbox` is `--internal` (no route out). The only way out is `egress-proxy` (`scripts/sandbox_net.sh up`, `remediation/egress_proxy.py`),
an allowlisting forward proxy (registry hosts only). Verified live: allowed host 200, non-allowlisted host and metadata IP blocked, direct (no proxy) connection fails. The repo is mounted at the same absolute path, per-repo caches
(Maven `.m2-clean`, Go `.gomodcache`, Cargo `.cargo-home`, NuGet `.nuget-packages`, Bundler `.bundle-clean`) live inside it so they persist across steps of one job; a generated passwd/group lets arbitrary uids work (.NET needs one).
Meteor needs a writable warehouse: `scripts/meteor_volume.sh` seeds a named volume from the image.

Known limits: Maven resolver HTTP ignores JVM proxy flags (proxy is written into a generated settings.xml); the proxy allowlist is a hostname list (no TLS inspection); the Docker daemon on this machine restarted once during heavy image builds (disk at 95%+), which invalidated one dotnet run that was repeated.
