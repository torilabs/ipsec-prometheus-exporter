# IPSec Prometheus Exporter

_The IPSec Prometheus exporter connects to [strongSwan][strongswan] via the VICI API and
exposes [Security Associations (SAs)][strongswan-sa] metrics. Optionally [X509 certificate][strongswan-x509]
and [connection configuration][strongswan-conn] metrics can be turned on._

Collected metrics (together with application metrics) are exposed on
`/metrics` endpoint. Prometheus target is then configured with this endpoint
and port e.g. `http://localhost:8079/metrics`.

## Contents

- [How it works](#how-it-works)
- [Configuration](#configuration)
- [Metrics](#metrics)
- [Build & Run](#build--run)
- [Docker image](#docker-image)
- [Prometheus scrape configuration](#prometheus-scrape-configuration)
- [Endpoints](#endpoints)
- [Troubleshooting](#troubleshooting)
- [Development](#development)

## How it works

The exporter keeps no state. On every scrape of `/metrics` it opens a new VICI
session to strongSwan, runs the relevant list command (`list-sas`, and
optionally `list-certs` and `list-conns`), converts the result into metrics and
closes the session. Metrics therefore always reflect the current state of
strongSwan, and an SA that disappears also disappears from the output.

## Requirements

- strongSwan with the `vici` plugin enabled (the default in strongSwan 5.2+).
- The VICI socket must be reachable from the exporter. By default charon listens
  on the unix socket `/var/run/charon.vici`. To use TCP (e.g. when the exporter
  runs in a container), configure it in `strongswan.conf`:

  ```
  charon {
    plugins {
      vici {
        socket = tcp://127.0.0.1:4502
      }
    }
  }
  ```

  VICI has **no authentication or encryption**. Never expose it on a public
  interface; bind it to localhost or a private network only.

## Configuration

IPSec Prometheus exporter is configured via command-line arguments. If not
provided, the default values are used.

### Command-line arguments

All arguments are optional. If the default value matches your choice you can omit it.
Boolean flags can be given as `--enable-cert-metrics` or `--enable-cert-metrics=true`.

```
Options and default values:
--server-port=8079              Application listen port where the collected metrics are available
--server-host=""                Application listen host where the collected metrics are available (empty for all hosts)
--log-level=info                Logging level (debug, info, warn, error)
--vici-network=tcp              Vici network scheme (tcp, udp, unix)
--vici-address=localhost:4502   IP address or hostname with a port or unix socket path
                                IPv6 is supported. Use address in format of "[fd12:3456:789a::1]:4502"
                                For a unix socket use e.g. --vici-network=unix --vici-address=/var/run/charon.vici
--enable-cert-metrics=false     Enable collecting of X509 certificate metrics (true, false)
--enable-conn-metrics=false     Enable collecting of connection configuration metrics (true, false)
```

## Metrics

All metrics are exposed as **gauges** with the `strongswan_` prefix. Flags are
exported as `1` (yes) or `0` (no). Descriptions are based on the VICI
[`list-sa`][strongswan-sa], [`list-cert`][strongswan-x509] and
[`list-conn`][strongswan-conn] documentation.

If strongSwan cannot be reached or the command fails, only the corresponding
`*_count` metric is exported with value `0` (the failure is logged at warn level)
and the `/healthcheck` endpoint reports an error. Alert on a missing or zero
`strongswan_ike_count` together with the health check to distinguish "no tunnels"
from "strongSwan unreachable".

### Security Associations

Always collected, from the Vici [`list-sas`][strongswan-list-sa] command.

| Metric                                  | Labels                                                                    | Description                                                         |
|-----------------------------------------|---------------------------------------------------------------------------|---------------------------------------------------------------------|
| `strongswan_ike_count`                  | –                                                                         | Number of known IKE SAs                                             |
| `strongswan_ike_info`                   | `ike_name`, `ike_id`, `local_id`, `remote_id`, `remote_host`              | Always `1`; carries the IKE identities and the peer address         |
| `strongswan_ike_version`                | `ike_name`, `ike_id`                                                      | IKE version                                                         |
| `strongswan_ike_status`                 | `ike_name`, `ike_id`                                                      | See [Status values](#status-values)                                 |
| `strongswan_ike_initiator`              | `ike_name`, `ike_id`                                                      | `1` if the local side initiated the IKE SA                          |
| `strongswan_ike_nat_local`              | `ike_name`, `ike_id`                                                      | `1` if the local endpoint is behind NAT                             |
| `strongswan_ike_nat_remote`             | `ike_name`, `ike_id`                                                      | `1` if the remote endpoint is behind NAT                            |
| `strongswan_ike_nat_fake`               | `ike_name`, `ike_id`                                                      | `1` if the NAT situation has been faked as responder                |
| `strongswan_ike_nat_any`                | `ike_name`, `ike_id`                                                      | `1` if any endpoint is behind NAT (also if faked)                   |
| `strongswan_ike_encryption_key_size`    | `ike_name`, `ike_id`, `algorithm`, `dh_group`                             | Key size of the encryption algorithm                                |
| `strongswan_ike_integrity_key_size`     | `ike_name`, `ike_id`, `algorithm`, `dh_group`                             | Key size of the integrity algorithm                                 |
| `strongswan_ike_established_seconds`    | `ike_name`, `ike_id`                                                      | Seconds since the IKE SA was established                            |
| `strongswan_ike_rekey_seconds`          | `ike_name`, `ike_id`                                                      | Seconds until the IKE SA is rekeyed                                 |
| `strongswan_ike_reauth_seconds`         | `ike_name`, `ike_id`                                                      | Seconds until the IKE SA is reauthenticated                         |
| `strongswan_ike_children_size`          | `ike_name`, `ike_id`                                                      | Number of child SAs of the IKE SA                                   |
| `strongswan_sa_status`                  | `ike_name`, `ike_id`, `child_name`, `child_id`, `local_ts`, `remote_ts`   | See [Status values](#status-values)                                 |
| `strongswan_sa_encap`                   | `ike_name`, `ike_id`, `child_name`, `child_id`                            | `1` if packets are forced into UDP encapsulation                    |
| `strongswan_sa_encryption_key_size`     | `ike_name`, `ike_id`, `child_name`, `child_id`, `algorithm`, `dh_group`   | Key size of the encryption algorithm                                |
| `strongswan_sa_integrity_key_size`      | `ike_name`, `ike_id`, `child_name`, `child_id`, `algorithm`, `dh_group`   | Key size of the integrity algorithm                                 |
| `strongswan_sa_inbound_bytes`           | `ike_name`, `ike_id`, `child_name`, `child_id`, `local_ts`, `remote_ts`   | Bytes received                                                      |
| `strongswan_sa_inbound_packets`         | `ike_name`, `ike_id`, `child_name`, `child_id`, `local_ts`, `remote_ts`   | Packets received                                                    |
| `strongswan_sa_last_inbound_seconds`    | `ike_name`, `ike_id`, `child_name`, `child_id`, `local_ts`, `remote_ts`   | Seconds since the last inbound packet                               |
| `strongswan_sa_outbound_bytes`          | `ike_name`, `ike_id`, `child_name`, `child_id`, `local_ts`, `remote_ts`   | Bytes sent                                                          |
| `strongswan_sa_outbound_packets`        | `ike_name`, `ike_id`, `child_name`, `child_id`, `local_ts`, `remote_ts`   | Packets sent                                                        |
| `strongswan_sa_last_outbound_seconds`   | `ike_name`, `ike_id`, `child_name`, `child_id`, `local_ts`, `remote_ts`   | Seconds since the last outbound packet                              |
| `strongswan_sa_established_seconds`     | `ike_name`, `ike_id`, `child_name`, `child_id`                            | Seconds since the child SA was installed                            |
| `strongswan_sa_rekey_seconds`           | `ike_name`, `ike_id`, `child_name`, `child_id`                            | Seconds until the child SA is rekeyed                               |
| `strongswan_sa_lifetime_seconds`        | `ike_name`, `ike_id`, `child_name`, `child_id`                            | Seconds until the child SA lifetime expires                         |

### X509 certificates

Collected with `--enable-cert-metrics=true`, from the Vici
[`list-certs`](https://github.com/strongswan/strongswan/blob/master/src/libcharon/plugins/vici/README.md#list-certs)
command.

| Metric                        | Labels                                                  | Description                                  |
|-------------------------------|---------------------------------------------------------|----------------------------------------------|
| `strongswan_cert_count`       | –                                                       | Number of X509 certificates                  |
| `strongswan_cert_valid`       | `serial_number`, `subject`, `not_before`, `not_after`   | `1` if the certificate is currently valid    |
| `strongswan_cert_expire_secs` | `serial_number`, `subject`, `not_before`, `not_after`   | Seconds until the certificate expires        |

### Connections

Collected with `--enable-conn-metrics=true`, from the Vici
[`list-conns`](https://github.com/strongswan/strongswan/blob/master/src/libcharon/plugins/vici/README.md#list-conn)
command. Interval metrics are only exported when the interval is configured.

| Metric                                | Labels                              | Description                                   |
|---------------------------------------|-------------------------------------|-----------------------------------------------|
| `strongswan_conn_count`               | –                                   | Number of loaded connections                  |
| `strongswan_conn_version`             | `conn_name`, `version`              | Always `1`; `version` is the IKE version      |
| `strongswan_conn_reauth_time`         | `conn_name`                         | IKE SA reauthentication interval in seconds   |
| `strongswan_conn_rekey_time`          | `conn_name`                         | IKE SA rekeying interval in seconds           |
| `strongswan_conn_child_count`         | `conn_name`                         | Number of child SA configurations             |
| `strongswan_conn_child_rekey_time`    | `conn_name`, `child_name`, `mode`   | Child SA rekeying interval in seconds         |
| `strongswan_conn_child_rekey_bytes`   | `conn_name`, `child_name`, `mode`   | Child SA rekeying interval in bytes           |
| `strongswan_conn_child_rekey_packets` | `conn_name`, `child_name`, `mode`   | Child SA rekeying interval in packets         |

### Labels

| Label                     | Meaning                                                                                                    |
|---------------------------|------------------------------------------------------------------------------------------------------------|
| `ike_name`                | Name of the connection the IKE SA belongs to                                                               |
| `ike_id`                  | strongSwan's `uniqueid` of the IKE SA; a reconnecting peer gets a new one                                  |
| `local_id`, `remote_id`   | IKE identities of the local and the remote side                                                            |
| `remote_host`             | Address of the remote peer; behind NAT this is the public address and may change during the IKE SA        |
| `child_name`, `child_id`  | Name and `uniqueid` of the child SA                                                                        |
| `local_ts`, `remote_ts`   | Traffic selectors of the child SA, multiple selectors joined with `;`                                      |

### Status values

| Metric                | Value | Description                                                                              |
|-----------------------|-------|------------------------------------------------------------------------------------------|
| `strongswan_*_status` | 0     | The tunnel is installed and is up and running (VICI state `INSTALLED`, `REKEYED`, `REKEYING`). |
| `strongswan_*_status` | 1     | The connection is established (VICI state `ESTABLISHED`).                                |
| `strongswan_*_status` | 2     | The tunnel or connection is down (empty state).                                          |
| `strongswan_*_status` | 3     | The tunnel or connection status is not recognized (any other state, e.g. `CONNECTING`).  |

Note that for child SAs `0` means "up and running", whereas for IKE SAs the usual
healthy value is `1`.

### Notes

- Certificate metrics carry `not_before`/`not_after` as labels, so a renewed
  certificate creates a new series (the old one disappears). Only X509
  certificates loaded in strongSwan are reported; other types are skipped.
- `strongswan_conn_version` reports `version="0"` when the connection accepts
  both IKE versions.
- `ike_id`/`child_id` change on every reconnect, so avoid using them in
  long-term aggregations; prefer `ike_name`, `remote_id` or `child_name`.

### Query examples

`strongswan_ike_info` carries the identities once per IKE SA. Join it on
`ike_name` and `ike_id` to put them on any `strongswan_ike_*` or
`strongswan_sa_*` metric.

Remote identities currently connected via the connection `aps`:

```promql
strongswan_ike_info{ike_name="aps"}
```

Inbound traffic per remote identity:

```promql
sum by (remote_id) (
  rate(strongswan_sa_inbound_bytes[5m])
  * on (ike_name, ike_id) group_left (remote_id)
  strongswan_ike_info
)
```

Child SA status with the remote identity and address:

```promql
strongswan_sa_status
* on (ike_name, ike_id) group_left (remote_id, remote_host)
strongswan_ike_info
```

## Build & Run
To build the binary run:
```bash
make build
```

Run the binary with optional arguments provided:
```bash
./ipsec-prometheus-exporter [--server-port=8079] [--server-host=""] [--log-level=info] [--vici-network=tcp] [--vici-address=localhost:4502] [--enable-cert-metrics=false] [--enable-conn-metrics=false]
```

Example connecting to a local unix socket with all optional metrics enabled:
```bash
./ipsec-prometheus-exporter --vici-network=unix --vici-address=/var/run/charon.vici \
  --enable-cert-metrics --enable-conn-metrics
```

The exporter stops on `SIGINT`/`SIGTERM`, giving in-flight requests up to 60 seconds to finish.

## Docker image
Public docker image is available for multiple platforms:
https://hub.docker.com/r/torilabs/ipsec-prometheus-exporter
```
docker run -it -p 8079:8079 --rm torilabs/ipsec-prometheus-exporter:latest --server-port=8079
```
Images are tagged `latest` and with the release version (e.g. `v1.2.3`); pin a version in production.
Supported platforms: `linux/amd64`, `linux/arm64` and `linux/arm/v7`. Arguments are passed after the image name.

The container must reach the VICI socket. Either use TCP, e.g. with strongSwan on the host:
```
docker run -p 8079:8079 --rm torilabs/ipsec-prometheus-exporter:latest \
  --vici-address=host.docker.internal:4502
```
or share the unix socket with the container:
```
docker run -p 8079:8079 -v /var/run/charon.vici:/var/run/charon.vici --rm \
  torilabs/ipsec-prometheus-exporter:latest \
  --vici-network=unix --vici-address=/var/run/charon.vici
```
Alternatively run it with `--network=host` next to a strongSwan listening on `localhost:4502`.

## Prometheus scrape configuration

```yaml
scrape_configs:
  - job_name: ipsec
    static_configs:
      - targets: ["localhost:8079"]
```

## Endpoints

| Path           | Description                                                                         |
|----------------|-------------------------------------------------------------------------------------|
| `/metrics`     | strongSwan metrics plus Go/process application metrics in Prometheus format.        |
| `/healthcheck` | JSON health status; the `vici` check fails when a VICI session cannot be opened.    |

Both endpoints time out after 30 seconds.

## Troubleshooting

- **`Error connecting to Vici API` in the log, `strongswan_ike_count 0`** – verify `--vici-network` and `--vici-address`, that the `vici` plugin socket is configured as shown in [Requirements](#requirements), and that the exporter can reach it (firewall, container network, socket file permissions).
- **No certificate or connection metrics** – they are disabled by default; add `--enable-cert-metrics` / `--enable-conn-metrics`.
- **No `strongswan_conn_*_rekey_*` series** – interval metrics are exported only when the interval is configured on the connection.
- **Need more detail** – start with `--log-level=debug`.
- **Check health** – `curl http://localhost:8079/healthcheck`.

## Development

```bash
make test    # unit tests with race detector
make check   # golangci-lint
make all     # clean, check, test, build
```

The integration tests in `it/` start a strongSwan server and client with docker-compose; `it/strongswan.conf` is a working example of a TCP VICI socket.


## References

[strongswan]: https://www.strongswan.org/
[strongswan-sa]: https://github.com/strongswan/strongswan/blob/master/src/libcharon/plugins/vici/README.md#list-sa
[strongswan-x509]: https://github.com/strongswan/strongswan/blob/master/src/libcharon/plugins/vici/README.md#list-certs
[strongswan-conn]: https://github.com/strongswan/strongswan/blob/master/src/libcharon/plugins/vici/README.md#list-conn
[strongswan-list-sa]: https://github.com/strongswan/strongswan/blob/master/src/libcharon/plugins/vici/README.md#list-sa

