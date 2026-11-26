# Rabbit install and upgrade

## Requirements

- Docker Engine or Docker Desktop, and Docker Compose v2 (`docker compose version` works)
- Git, and a network that can reach GitHub or GHCR and the model service
- An OpenAI-compatible model key (GLM, DeepSeek, or another provider)
- A working Docker daemon. The dispatcher mounts the Docker socket to start task containers, so run this only on a host you trust

The web service binds `127.0.0.1:8000` by default. For remote access, put your own reverse proxy and access control in front of it.

## Which repository to clone

Use the English product line:

```text
https://github.com/mastercho/Rabbit.git
branch: main
```

Do **not** install from `https://github.com/Rabbit0007/Rabbit.git` or from old tags such as `v0.3.1` / `v1.0` on that repository. Those checkouts still contain the Chinese UI and Chinese README. If the login page, dashboard, and project forms are in Chinese after a fresh install, you cloned the wrong remote or checked out an old Chinese tag. Recreate the checkout from `mastercho/Rabbit` `main` and rebuild.

## First install

```bash
git clone https://github.com/mastercho/Rabbit.git
cd Rabbit
git checkout main
cp .env.example .env
cp dispatch.yaml dispatch.local.yaml
chmod 600 .env dispatch.local.yaml
```

Edit `.env` and set a different random value for each of the three service tokens. `openssl rand -hex 32` or `python3 -c "import secrets; print(secrets.token_hex(32))"` is fine. Do not put the model key in `.env`.

```dotenv
CAIRN_INTERNAL_TOKEN=<random value A>
CAIRN_DISPATCHER_INTERNAL_TOKEN=<random value B>
CAIRN_WORKER_EGRESS_PROXY_TOKEN=<random value C>
```

Edit `dispatch.local.yaml` and replace `PI_API_KEY: replace-with-your-model-api-key` with your model key. The four workers share a YAML anchor, so change it once in the first worker's `env`. If you change models, also update `PI_MODEL`, `PI_BASE_URL`, and `PI_PROVIDER_API`.

Git ignores `dispatch.local.yaml` and `.env`. Do not upload them to a public repository or attach them to a ticket. If a container cannot reach the Server, check that `TSEC_SERVER_HOST` in the local config is an address the task container can actually use. Addresses between Compose services should stay as configured. Do not casually change `server: http://rabbit-pentest-server:8000`.

```bash
docker compose config -q
docker build --platform linux/amd64 -f container/Dockerfile.pi -t rabbit-pentest-worker:pi-0.84.4-jdk .
docker compose up -d --build --force-recreate
docker compose ps
```

Always use `--build` on first install and after a re-clone. `docker compose up` without `--build` will keep an older `rabbit-pentest-app:latest` if one already exists on the machine.

Open `http://127.0.0.1:8000/` in a browser and register the first account. The product surface is English. Follow startup logs with `docker compose logs -f pentest-server pentest-dispatcher`. The first build downloads Node, Python dependencies, and the worker base image. How long that takes depends on the network.

The image build runs `npm ci` and `npm run build`. The host does not need Node. On Docker Desktop, allow access to the project directory and make sure the daemon can start task containers.

On WSL, `http://127.0.0.1:8000/` inside Linux is not always the same listener as Windows. If WSL `curl http://127.0.0.1:8000/` returns HTML but the Windows browser shows `{"detail":"Not Found"}`, another Windows process owns port 8000. Identify it with `netstat -ano | findstr :8000`, or publish Compose as `"18000:8000"` and open `http://127.0.0.1:18000/`.

## Upgrade an existing checkout

1. Stop running projects. Record `docker compose ps` and the local `git status`. Before upgrading, back up `datas/cairn/`, the Docker volume `rabbit-pentest-artifacts`, `.env`, and the local worker config.
2. If the model key was written directly into the tracked `dispatch.yaml`, copy it to `dispatch.local.yaml` first. Confirm Git ignores that file and the contents are right. Do not commit the key.
3. After you have saved or discarded other local uncommitted changes, run:

```bash
git remote set-url origin https://github.com/mastercho/Rabbit.git
git fetch origin
git checkout main
git pull --ff-only origin main
```

Compare `.env.example` with your `.env` and confirm all three service tokens are set. Confirm `dispatch.yaml` still expects worker image `rabbit-pentest-worker:pi-0.84.4-jdk`.
4. Rebuild the worker image if the Dockerfile or tag changed, then run `docker compose up -d --build`. Check `docker compose ps`, sign in in the browser, and run a worker connectivity test.

An upgrade does not delete `datas/cairn/` or named volumes. Do not run `docker compose down -v` unless you intend to wipe persistent data.

If this machine was originally cloned from `Rabbit0007/Rabbit`, switching the remote to `mastercho/Rabbit` and rebuilding is required to leave the Chinese UI behind. Keep the old `datas/cairn/` backup before you rebuild if you need the project data.

## Day to day

```bash
docker compose ps
docker compose logs -f pentest-server pentest-dispatcher
docker compose down
```

The Server database is `./datas/cairn/`. Some runtime evidence is in the Docker volume `rabbit-pentest-artifacts`. Worker configuration is `dispatch.local.yaml`. Changes made on the Workers page are written to that local file. After frontend or backend source changes, run `docker compose up -d --build` again.

After editing `dispatch.local.yaml`, run `docker compose up -d --force-recreate pentest-dispatcher`. A plain `restart` does not reload a single-file bind mount.

## Common problems

- **The whole UI is Chinese.** Two separate causes:
  1. Wrong tree: checkout from `Rabbit0007/Rabbit` or an old Chinese tag. Clone `https://github.com/mastercho/Rabbit.git`, stay on `main`.
  2. Stale Docker image: `rm -rf Rabbit` does **not** delete `rabbit-pentest-app:latest`. Plain `docker compose up` reuses that image, so a Chinese build from an earlier install keeps serving Chinese HTML/JS. Confirm the source is English with `grep -n "Leave attacks" cairn/frontend/src/App.jsx`, then force a rebuild:

```bash
docker compose down
docker image rm -f rabbit-pentest-app:latest
docker compose up -d --build --force-recreate
```

  Hard-refresh the browser (Ctrl+Shift+R). If it is still Chinese, another stack may own port 8000 (`docker ps -a` and Windows `netstat -ano | findstr :8000`).
- **The page has no styles or scripts.** Rebuild the app image. Current `main` builds the frontend static assets during the Docker image build. Never rely on `docker compose up` alone after a language or UI change; always pass `--build`.
- **Dispatcher fails with `ImageNotFound` for `rabbit-pentest-worker:pi-0.84.4-jdk`.** Build that tag locally before starting the dispatcher. Compose does not build the worker image.
- **`Step requires manual review` / `needs_attention`.** Rabbit’s step recovery journal blocked auto re-run after a failed timeout/summary. For Cairn-style release-and-retry, set `runtime.step_recovery: disabled` in `dispatch.local.yaml`, then `docker compose up -d --force-recreate pentest-dispatcher`. Abandon or release any step that is already stuck before the change.
- **A worker test fails.** Check the model key, model name, and base URL. Confirm the task container can reach the Server named by `TSEC_SERVER_HOST`. A down model service does not stop the web page from starting.
- **The stack will not start.** Check `docker compose config -q`, `docker compose ps`, and the service logs. Confirm port 8000 is free, or remap the publish port.
- **A local config change has no effect.** Compose mounts `dispatch.local.yaml` by default. To use another file, set `CAIRN_DISPATCH_CONFIG` to a config file name inside the repository root.
