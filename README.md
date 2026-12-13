# Scroll

Provisionador automático, idempotente y blindado para repositorio público de GitHub Actions orientado a crear una VPS **Oracle Cloud Always Free** (`VM.Standard.A1.Flex`).

## Especificaciones objetivo (Modo Cascada)

- **Shape:** `VM.Standard.A1.Flex` (Ampere ARM64)
- **Prioridad 1 (`2c-12g`):** `2 OCPUs` / `12 GB RAM` / `200 GB` Boot Volume (`10 VPU`)
- **Fallback automático (`1c-6g`):** `1 OCPU` / `6 GB RAM` / `100 GB` Boot Volume (`10 VPU`), preservando la otra mitad del cupo Always Free
- **Gate multi-tier:** consulta ambos tamaños en una sola llamada `create_compute_capacity_report` por AD antes de intentar lanzar
- **Sistema operativo:** última imagen oficial `Canonical Ubuntu 24.04` (`aarch64`, no Minimal)
- **Red:** autodescubre una subnet pública existente (o crea `VCN + Internet Gateway + Route Table + Subnet pública` automáticamente si no existe)
- **Idempotencia:** si ya existe una instancia `VM.Standard.A1.Flex` en la cuenta (`RUNNING`, `PROVISIONING`, `STARTING`, `STOPPING` o `STOPPED`), termina con éxito sin duplicar
- **Modos (`--mode` / env `SCROLL_MODE`):** `cascade` (default), `primary-only` o `fallback-only`

## Blindaje de seguridad para repositorio público

- **Triggers restringidos:** únicamente `schedule` (cada 6 horas, ventana máxima de `5.5h` respetando `hours` del bundle) y `workflow_dispatch`. Nunca corre en `push` ni `pull_request`.
- **Guardia de repositorio:** `if: github.repository == 'agusllama/Scroll'` en el job.
- **Permisos mínimos:** `permissions: {}` a nivel workflow y `contents: read` en el job; `persist-credentials: false` en checkout.
- **Supply-chain:** todas las GitHub Actions fijadas por commit SHA completo (`actions/checkout` y `actions/setup-python`).
- **Concurrencia controlada:** grupo `scroll-oci-provisioner` con `cancel-in-progress: false`.
- **Clave privada solo en memoria:** la clave PEM se carga mediante `key_content` en el SDK oficial `oci`, sin escribir archivos `.pem` en disco.
- **Doble capa anti-fugas:** registro dinámico de `::add-mask::` + filtro regex que sanitiza OCIDs, direcciones IPv4/IPv6, claves SSH, bloques PEM, fingerprints, URLs y emails. Al crear la instancia, **no se imprime la IP pública** en los logs.

## Monitor en vivo

- **Dashboard público en Cloudflare Workers (solo métricas numéricas):** https://scroll-status.agusllama1.workers.dev

## Secrets requeridos

Configurar en **Settings → Secrets and variables → Actions**:

| Secret | Obligatorio | Descripción |
| --- | --- | --- |
| `OCI_BUNDLE` | Sí | JSON codificado en Base64 con `user`, `fingerprint`, `tenancy`, `region`, `key_pem`, `ssh_pub` y `hours` opcional. |
| `NOTIFY_WEBHOOK_URL` | No | Webhook privado (Discord / Slack) para recibir aviso cuando se cree la instancia (sin exponer secretos en logs). |
| `STATUS_PUSH_URL` | No | Endpoint privado (`POST /update`) del Cloudflare Worker de monitoreo. |
| `STATUS_PUSH_TOKEN` | No | Token Bearer secreto para autenticar el envío de contadores al Worker. |
