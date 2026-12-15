# Mihomo Manager v1.0.2 — Kubernetes

## Storage and deployment model

Run exactly one application instance, one Uvicorn worker, one persistent database.
Use Deployment replicas: 1 and strategy: Recreate, not a rolling update or HPA.
ReadWriteOnce alone does not enforce one Pod; never mount the same live database in two running instances.

Prefer a local filesystem on a block PVC (e.g. RBD, Longhorn, vSphere CSI) for /data. SQLite WAL does not work reliably on network filesystems. See [SQLite WAL](https://www.sqlite.org/wal.html) and [SQLite over a network](https://www.sqlite.org/useovernet.html).

| Environment variable | Purpose |
| --- | --- |
| SQLITE_JOURNAL_MODE=AUTO | Default: DELETE on recognized NFS/CIFS/CephFS/GlusterFS, WAL otherwise |
| SQLITE_JOURNAL_MODE=DELETE | Explicit temporary workaround when the live database is on NFS |
| SQLITE_JOURNAL_MODE=WAL | Use on a suitable local/block filesystem |
| BACKUP_DIR=/backups | Optional separate mounted directory for retained scheduled/manual SQLite backup files |

Mount detection uses Linux /proc/self/mountinfo and cannot identify every filesystem. Startup logs report the detected filesystem and selected journal mode; explicit settings override AUTO. Changing the mode is done during exclusive startup and must succeed. DELETE on NFS does not fix filesystem outages or unreliable locking, and is not equivalent to a supported HA database architecture.

BACKUP_DIR does not change the live database location. Retained backups are made locally through SQLite Backup API, finalized in DELETE mode, checked, copied to a temporary file in BACKUP_DIR and renamed after copying. Temporary download snapshots and restore staging/safety copies stay under /data. If you change BACKUP_DIR, existing retained files are not moved automatically; copy finalized backup files separately while the old instance is stopped. Monitor space on both volumes.

## Example manifests

[deploy/kubernetes.yaml](deploy/kubernetes.yaml) contains a Deployment, block PVC and ClusterIP Service. It is an example, not a drop-in replacement for an existing installation. Set a real StorageClass, hostname, registry access and appropriate network policies. For an existing installation keep its PVC and SECRET_KEY. The image tag v1.0.2 will be available only after successful publication in GHCR.

Create the Secret securely from a local protected env file with ADMIN_PASSWORD and SECRET_KEY (and optionally SOURCE_HTTPS_PROXY); never commit that file:

```bash
kubectl -n mihomo create secret generic mihomo-manager-secrets --from-env-file=/secure/mihomo-secrets.env
```

Configure the actual namespace and Ingress with trusted TLS. Route / to service mihomo-manager:8080, restrict admin paths to management networks and set the upload body size to BACKUP_MAX_MIB. No inbound WebSocket upgrade is required by the manager UI. Outbound router traffic streams need connectivity from the Pod to the Mihomo API.

For separate NFS backups, create a second PVC with the intended NFS StorageClass, mount it at /backups and set BACKUP_DIR=/backups. Ensure UID/GID 10001 can create, rename and remove files on the NFS export (root squash may prevent fsGroup from fixing ownership). Keep /data on local/block storage. Do not mount an empty replacement PVC over the current /data without migrating.

## Probes and resources

- /livez is an event-loop liveness check without SQLite.
- /readyz (also /healthz) checks a database read with a one-second SQLite lock timeout and returns 503 when SQLite reports an error. This does not impose a hard timeout on filesystem IO.
- Initial example: 2 CPU / 2 GiB request, 4 CPU / 8 GiB limit. Tune after observing actual source sizes, revision history and memory. Large imports/publications can require additional resources.

```bash
kubectl -n mihomo get pods -o wide
kubectl -n mihomo top pods
kubectl -n mihomo get pvc
kubectl -n mihomo logs deploy/mihomo-manager --tail=100
kubectl -n mihomo port-forward deploy/mihomo-manager 18080:8080
```

With the port forward running, use another terminal:

```bash
curl -fsS --max-time 5 http://127.0.0.1:18080/livez
curl -fsS --max-time 5 http://127.0.0.1:18080/readyz
```

A successful liveness check and failing readiness check point toward database/storage issues. If both succeed while the browser is stuck, inspect /api/session, /api/state and ingress access/error logs. Check Pod restarts, OOMKilled, CPU throttling and NFS latency. HTTP API requests in the UI now have timeouts and a connection retry screen; a failed write request may still have completed server-side, so check state before retrying.

## Move from NFS to block storage

Download a consistent SQLite backup from the old UI (or create one via SQLite Backup API on the old volume); save the exact SECRET_KEY and original environment. Stop the old instance and ensure its Pod has terminated. Do not copy the live manager.db alone and do not manually delete WAL/SHM. Start one new instance on the new PVC with the same key; upload the backup, restart the Pod to apply restore, verify tokens, revision, rules, OIDC and provider hashes. Only then change routing/DNS and re-enable automation. Keep the old volume until verified. See [MIGRATION.md](MIGRATION.md).

## Scope

v1.0.2 reduces lock contention in authentication and moves monitoring and proxy database work off the event loop. MRS publication still materializes artifacts inside a write transaction to preserve atomicity. Large publication transactions can still delay other writes; this version does not claim that NFS hangs or all contention are eliminated. Kubernetes and a real NFS server must be tested in the target environment.
