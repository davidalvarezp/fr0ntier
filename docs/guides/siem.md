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
