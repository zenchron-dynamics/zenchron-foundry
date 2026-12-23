# Example: Laravel on the Zenchron platform (php-fpm + nginx + worker)

Reference only — copy into a real Laravel repo and adapt. No app code shipped here.

## Build

> **This example does not build as-is, by design.** The Dockerfile runs
> `COPY composer.json composer.lock ./`, and no app code ships here — copy these
> files into a real Laravel repository that has its own
> manifests. Because there is no manifest to watch, this directory is
> deliberately **not** in `.github/dependabot.yml`; `make validate` fails if a
> Dependabot entry is ever pointed at a directory without one (#119).

```bash
# from YOUR application repo, after copying this Dockerfile + compose files in:
docker compose build           # builds the app, worker and cli targets
```

## Run (hardened)

```bash
docker compose up -d --build
```

`compose.yml` pulls the hardening from `../../profiles/compose.security.yml`. Copy
that file into your repository too and adjust the `extends` paths.

App is served by nginx on <http://localhost:8080>.

## nginx site config

Copy the platform example and place it where compose mounts it:

```bash
mkdir -p deploy/nginx
cp ../../images/nginx/conf.d/app.conf.example deploy/nginx/app.conf
```

## Migrations / one-off

```bash
docker compose run --rm migrate           # php artisan migrate --force
docker compose run --rm migrate artisan about
```

## Production

Use `compose.prod.yml` with the images you built from this Dockerfile, pinned by
digest. Verify the Zenchron bases first (`scripts/verify-signatures.sh`) and
terminate TLS at your LB.

## Writable paths

`storage/` and `bootstrap/cache/` are the only writable mounts; the rootfs is
read-only. Sessions/cache should use Redis in production.
