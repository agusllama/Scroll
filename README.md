# Scroll

Provisionador automático, idempotente y blindado para repositorio público de GitHub Actions orientado a crear una VPS **Oracle Cloud Always Free** (`VM.Standard.A1.Flex`).

## Especificaciones objetivo (Modo Cascada + Estrategia Híbrida)

- **Shape:** `VM.Standard.A1.Flex` (Ampere ARM64)
- **Prioridad 1 (`2c-12g`):** `2 OCPUs` / `12 GB RAM` / `200 GB` Boot Volume (`10 VPU`)
- **Fallback 1 (`1c-6g`):** `1 OCPU` / `6 GB RAM` / `100 GB` Boot Volume (`10 VPU`)
- **Fallback 2 (`1c-4g`):** `1 OCPU` / `4 GB RAM` / `50 GB` Boot Volume (`10 VPU`) para tolerar fragmentación de RAM o disco parcial
- **Estrategia de sondeo (`--strategy` / env `SCROLL_STRATEGY`):** `hybrid` (default: `CapacityReport` multi-tier + sondas directas `launch_instance` de **1 solo disparo por AD** con cooldown de `14 min`/AD, gap global de `3 min` y warmup de `60s`, desacopladas del ritmo de `CapacityReport` y omitiendo tiers `HARDWARE_NOT_SUPPORTED`), `capacity-report` o `direct`
- **Ritmo adaptativo AIMD:** base `~12s` (mín. `9s`, con jitter), desvío automático del pico global `:59:58–:00:44` UTC, penalización suave ante `429` en `:00/:01` y recuperación gradual (`-5s` cada `20` intentos limpios); un `429` en sonda directa `hybrid` solo pone cooldown de `25 min` a ese AD sin frenar `CapacityReport`
- **Telemetría KV eficiente:** publicación al Cloudflare Worker limitada por tiempo (cada `240s`, ~360 escrituras/día máx.; solo fuerza en el primer `429` del ciclo) para mantenerse holgadamente dentro del cupo gratuito
- **Sistema operativo:** última imagen oficial `Canonical Ubuntu 24.04` (`aarch64`, no Minimal ni GPU)
- **Red:** autodescubre una subnet pública existente (o crea `VCN + Internet Gateway + Route Table + Subnet pública` automáticamente si no existe)
- **Idempotencia:** paginada con guardia anti-ciclos; si ya existe una instancia `VM.Standard.A1.Flex` (`RUNNING`, `PROVISIONING`, `STARTING`, `STOPPING`, `STOPPED`, `CREATING_IMAGE` o `MOVING`), termina con éxito sin duplicar (incluyendo verificación tras timeout de red o HTTP `5xx` en `launch_instance`)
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
