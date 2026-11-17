# REST API

Everything the web interface does goes through the REST API (`https://<fw>:8443/api/v1`).

## Authentication

=== "API token"

    Create a token in **System → Administrators → API tokens** (role auditor, admin or
    superadmin, optional expiry) and send it as a bearer token:

    ```bash
    curl -k -H "Authorization: Bearer vx_…" https://fw:8443/api/v1/monitor/summary
    ```

=== "Session"

    `POST /api/v1/auth/login` sets an HttpOnly cookie and returns a `csrf` value. Every
    non-GET request must carry `X-CSRF-Token: <csrf>`.

Roles: **auditor** = `read`, **admin** = `read` + `write`, **superadmin** = everything
(`super`: users, tokens, shell, factory reset, service restarts).
Trusted hosts (System → Settings) also restrict API access.

## Example: add an address and commit

```bash
FW=https://192.168.10.1:8443/api/v1
H="Authorization: Bearer $TOKEN"
curl -sk -H "$H" -X POST $FW/config/addresses -d '{"name":"nas","type":"subnet","value":"192.168.10.5"}'
curl -sk -H "$H" $FW/commit/preview | jq '.preview.changes'
curl -sk -H "$H" -X POST $FW/commit -d '{"comment":"add nas","confirm_min":5}'
curl -sk -H "$H" -X POST $FW/commit/confirm
```

Validation errors return **422** with `details: [{path, message}]`; a locked candidate
returns **423**.
