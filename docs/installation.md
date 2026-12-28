# Installation

`dict` can run as a container or as a native server binary. The companion
`dict-cli` binary is a separate command-line client.

## Docker Compose

Use a dedicated deployment directory so persistent data stays outside the
application source tree:

```sh
mkdir -p dict-deployment
cd dict-deployment
curl -q -LSsf -o docker-compose.yml \
  https://raw.githubusercontent.com/apimgr/dict/main/docker/docker-compose.yml
docker compose up -d
```

The default Compose configuration publishes the web service on
`172.17.0.1:64580` and the DICT service on port `2628`. It persists
configuration and data under `./volumes/config` and `./volumes/data`. Review
the Compose file and [configuration reference](configuration.md) before
exposing the service beyond the host.

## Release binaries

Download the server binary for the target operating system and architecture
from the [GitHub releases](https://github.com/apimgr/dict/releases). Release
archives include platform binaries, the CLI, source archive, version metadata,
and checksums. Verify the downloaded checksum against the release checksum
file before running it.

The server accepts `--help` and `--version`. For a foreground launch with
explicit paths and listeners:

```sh
./dict --config /etc/dict --data /var/lib/dict --log /var/log/dict \
  --address 127.0.0.1 --port 64580 --dict-address 127.0.0.1 --dict-port 2628
```

Keep the service behind a trusted reverse proxy when it must be reached over
the network. Do not expose the DICT port unless native clients need it.

## Service manager

On supported systems, install the service using the server's service command:

```sh
sudo ./dict --service --install
sudo ./dict --service start
sudo ./dict --status
```

The service manager owns process startup and shutdown. Use
`./dict --service --help` to see supported actions for the current platform.
For Windows, run service installation from an elevated terminal.

Manual starts run in the foreground by default. On Unix, use `./dict
--daemon` to detach a one-off manual start, or set `server.daemonize: true`
in `server.yml` to make manual starts detach by default. Service-managed
starts and application containers stay in the foreground; Windows ignores
daemon mode and should use the Windows service instead.

## First start

The first start creates configuration files and a generated operator token in
`secrets.yml`. The server displays that token once in the startup banner. Save
it securely; it is required for operator endpoints. A malformed configured
token is preserved and operator authentication fails closed.

The browser is available at the configured HTTP listener. The API root,
health endpoint, and DICT listener are described in the [API
reference](api.md) and [security guide](security.md).
