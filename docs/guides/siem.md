# Grafana, SIEM & NAS export

All exporters are configured in **Monitoring → Exporters & Notifications**.

## Prometheus + Grafana

1. Create an exporter *Prometheus* listening on `:9273`, optional token, allowed
   scrapers `192.168.10.20/32`.
2. On the LAN interface enable administrative access **prometheus**. Commit.
3. Prometheus:

    ```yaml
    scrape_configs:
      - job_name: vixia
        scheme: http
        authorization:
          credentials: <token>
        static_configs:
          - targets: ["192.168.10.1:9273"]
    ```

Counters end in `_total`; rates (`*_bps`, `*_per_second`) are also exported as gauges.

## InfluxDB v2

Type *InfluxDB*, URL `http://influx:8086`, org, bucket and token. Points are written in
line protocol every interval with tag `host` and the metric labels.

## Wazuh / Graylog / QRadar (syslog CEF)

Type *Syslog*, address `siem:514`, transport TCP (or TLS), format **CEF**, streams
`firewall`, `dns`, `audit`, `alert`. Example message:

```text
<132>2026-11-28T10:12:03Z vixia CEF:0|Vixia|Vixia Firewall|0.1.0-beta.1|fw-deny|Firewall deny|6|rt=1764324723000 act=deny dpt=22 dst=203.0.113.2 deviceInboundInterface=port1 proto=tcp spt=51544 src=198.51.100.7
```

## Splunk

Type *HTTP*, URL `https://splunk:8088/services/collector`, format **Splunk HEC**, token
= HEC token. Events arrive with `sourcetype=vixia:<stream>`.

## Elasticsearch / OpenSearch

Type *HTTP*, URL `https://es:9200/_bulk`, format **Elasticsearch bulk**, prefix
`vixia` → indices `vixia-<stream>-YYYY.MM.DD`; API key in *Token* or basic auth.

## Grafana Loki

Type *HTTP*, URL `http://loki:3100/loki/api/v1/push`, format **Loki**. Labels:
`job=vixia`, `host`, `stream`.

## NAS archive

Mount the share (NFS or SMB) on the firewall, e.g. in `/etc/fstab`:

```text
nas:/export/vixia  /mnt/nas  nfs  defaults,_netdev,nofail  0 0
```

Then create an exporter *File* with directory `/mnt/nas/vixia`, the streams you want
and *keep days*. Files are named `vixia-<stream>-YYYY-MM-DD.jsonl`.
