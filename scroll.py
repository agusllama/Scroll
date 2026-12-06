#!/usr/bin/env python3
"""
Scroll - Provisionador idempotente y blindado para Oracle Cloud Always Free (VM.Standard.A1.Flex).

Diseñado específicamente para ejecutarse en repositorios públicos de GitHub Actions:
- Carga la clave PEM únicamente en memoria (`key_content`), sin tocar disco.
- Doble capa anti-fugas: `::add-mask::` en GitHub Actions + sanitización regex en todo log/error.
- Jamás imprime IPs, OCIDs, claves SSH, bloques PEM ni fingerprints en los logs.
- Autodescubre ADs (rotando todos), última imagen Ubuntu 24.04 ARM64 y subnet pública
  (creando VCN + IGW + Route Table + subnet pública si no existe ninguna).
- Idempotente: si ya existe una instancia VM.Standard.A1.Flex activa/aprovisionándose/detenida,
  finaliza limpio sin duplicar.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

TARGET_SHAPE = "VM.Standard.A1.Flex"
TARGET_OCPUS = 2.0
TARGET_MEMORY_GB = 12.0
TARGET_BOOT_GB = 200
TARGET_BOOT_VPU = 10
INSTANCE_DISPLAY_NAME = "scroll-ampere-ubuntu"

MAX_WINDOW_HOURS = 5.5
BASE_WAIT_SECONDS = 47
MAX_ADAPTIVE_WAIT_SECONDS = 75
JITTER_MIN = -4
JITTER_MAX = 6

# --- Patrones de sanitización (Capa 2 anti-fugas) ---
_RE_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----", re.MULTILINE
)
_RE_PEM_HEADER = re.compile(r"-----(?:BEGIN|END) [A-Z0-9 ]+-----")
_RE_OCID = re.compile(r"ocid1\.[a-z0-9_.-]+\.[a-z0-9_.-]+", re.IGNORECASE)
_RE_SSH_KEY = re.compile(
    r"\b(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp\d+)\s+[A-Za-z0-9+/=]{16,}(?:\s+[^\s,;\"']+)?",
    re.IGNORECASE,
)
_RE_FINGERPRINT = re.compile(r"\b(?:[0-9a-fA-F]{2}:){15}[0-9a-fA-F]{2}\b")
_RE_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_RE_IPV6 = re.compile(
    r"(?<![A-Za-z0-9:])(?:"
    r"(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{1,4}){0,5}"
    r"|::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}"
    r")(?![A-Za-z0-9:])"
)
_RE_URL = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

_DYNAMIC_SECRETS: set[str] = set()


def register_secret(value: str | None) -> None:
    """Registra valores sensibles para capa 1 (::add-mask::) y capa 2 (reemplazo literal).

    IMPORTANTE: ::add-mask:: en GitHub Actions es estrictamente de una sola línea;
    jamás emitir valores multilínea para evitar que líneas 2..N salgan en texto plano.
    """
    if not value:
        return
    cleaned = value.strip()
    if not cleaned:
        return
    in_gha = os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
    _DYNAMIC_SECRETS.add(cleaned)
    for raw_line in cleaned.splitlines():
        line = raw_line.strip().replace("\r", "").replace("\n", "")
        if len(line) >= 6:
            _DYNAMIC_SECRETS.add(line)
            if in_gha:
                print(f"::add-mask::{line}", flush=True)


def sanitize_text(text: str) -> str:
    """Elimina cualquier rastro de secretos, OCIDs, IPs, PEM, SSH, fingerprints, URLs y emails."""
    out = str(text)
    out = _RE_PEM_BLOCK.sub("[REDACTED_PEM]", out)
    for secret in sorted(_DYNAMIC_SECRETS, key=len, reverse=True):
        if secret in out:
            out = out.replace(secret, "[REDACTED]")
    out = _RE_PEM_HEADER.sub("[REDACTED_PEM]", out)
    out = _RE_SSH_KEY.sub("[REDACTED_SSH_KEY]", out)
    out = _RE_OCID.sub("[REDACTED_OCID]", out)
    out = _RE_FINGERPRINT.sub("[REDACTED_FINGERPRINT]", out)
    out = _RE_IPV4.sub("[REDACTED_IP]", out)
    out = _RE_IPV6.sub("[REDACTED_IPV6]", out)
    out = _RE_URL.sub("[REDACTED_URL]", out)
    out = _RE_EMAIL.sub("[REDACTED_EMAIL]", out)
    return out


def log(msg: str, level: str = "INFO") -> None:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    safe_msg = sanitize_text(msg)
    print(f"[{stamp}] [{level}] {safe_msg}", flush=True)


def short_ad_name(ad_name: str) -> str:
    """Devuelve solo el sufijo no sensible del Availability Domain (ej. AD-1)."""
    match = re.search(r"(AD-\d+)$", ad_name.strip(), re.IGNORECASE)
    if match:
        return match.group(1).upper()
    return "AD"


def load_bundle_from_env() -> dict[str, Any]:
    raw_env = os.environ.get("OCI_BUNDLE", "")
    register_secret(raw_env)
    raw = raw_env.replace(" ", "").replace("\n", "").replace("\r", "")
    if not raw:
        raise RuntimeError("Variable de entorno OCI_BUNDLE ausente o vacía.")

    try:
        decoded = base64.b64decode(raw).decode("utf-8")
        bundle = json.loads(decoded)
    except Exception as exc:
        raise RuntimeError("No se pudo decodificar OCI_BUNDLE (Base64/JSON inválido).") from exc

    required = ("user", "fingerprint", "tenancy", "region", "key_pem", "ssh_pub")
    missing = [k for k in required if not str(bundle.get(k, "")).strip()]
    if missing:
        raise RuntimeError(f"Faltan campos obligatorios en OCI_BUNDLE: {', '.join(missing)}")

    # Capa 1: enmascarar inmediatamente cada campo sensible antes de cualquier operación
    register_secret(bundle["user"])
    register_secret(bundle["tenancy"])
    register_secret(bundle["fingerprint"])
    register_secret(bundle["key_pem"])
    register_secret(bundle["ssh_pub"])
    ssh_parts = str(bundle["ssh_pub"]).strip().split()
    if len(ssh_parts) >= 2:
        register_secret(ssh_parts[1])

    webhook_url = os.environ.get("NOTIFY_WEBHOOK_URL", "").strip()
    if webhook_url:
        register_secret(webhook_url)

    return bundle


def compute_effective_hours(bundle: dict[str, Any], cli_max_hours: float | None = None) -> float:
    """Calcula ventana efectiva: máximo 5.5h, respetando `hours` del bundle (y override CLI)."""
    candidates = [MAX_WINDOW_HOURS]
    bundle_hours = bundle.get("hours")
    if bundle_hours is not None:
        try:
            bh = float(bundle_hours)
            if bh > 0:
                candidates.append(bh)
        except (TypeError, ValueError):
            pass
    if cli_max_hours is not None and cli_max_hours > 0:
        candidates.append(float(cli_max_hours))
    return max(0.05, min(candidates))


def build_oci_config(bundle: dict[str, Any]) -> dict[str, Any]:
    """Construye la configuración de OCI cargando la clave PEM solo en memoria (`key_content`)."""
    import oci

    cfg: dict[str, Any] = {
        "user": str(bundle["user"]).strip(),
        "fingerprint": str(bundle["fingerprint"]).strip(),
        "tenancy": str(bundle["tenancy"]).strip(),
        "region": str(bundle["region"]).strip(),
        "key_content": str(bundle["key_pem"]),
    }
    oci.config.validate_config(cfg)
    return cfg


def send_webhook_notification(message: str) -> None:
    """Envía notificación opcional a NOTIFY_WEBHOOK_URL (compatible con Discord y Slack)."""
    webhook_url = os.environ.get("NOTIFY_WEBHOOK_URL", "").strip()
    if not webhook_url:
        return
    register_secret(webhook_url)
    payload = json.dumps({"content": message, "text": message}).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "Scroll-OCI-Provisioner/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            log(f"Notificación webhook enviada (HTTP {resp.status}).", "OK")
    except urllib.error.HTTPError as exc:
        log(f"No se pudo entregar notificación webhook (HTTP {exc.code}).", "WARN")
    except Exception:
        log("No se pudo entregar notificación webhook por error de red.", "WARN")


class StatusPublisher:
    """Publica métricas numéricas sanitizadas a un endpoint privado (ej. Cloudflare Worker + KV)."""

    def __init__(self) -> None:
        self.url = os.environ.get("STATUS_PUSH_URL", "").strip()
        self.token = os.environ.get("STATUS_PUSH_TOKEN", "").strip()
        self.run_id = os.environ.get("GITHUB_RUN_ID", "").strip()
        self.enabled = bool(self.url and self.token)
        self.run_started_at = datetime.now(timezone.utc).isoformat()
        if self.url:
            register_secret(self.url)
        if self.token:
            register_secret(self.token)

    def publish(
        self,
        *,
        state: str,
        run_attempts: int,
        rate_limits_429: int,
        last_ad: str,
        last_result: str,
        pace_seconds: int,
        remaining_minutes: int,
        window_hours: float,
    ) -> None:
        if not self.enabled:
            return
        payload = {
            "state": sanitize_text(state),
            "run_id": self.run_id,
            "run_attempts": int(run_attempts),
            "rate_limits_429": int(rate_limits_429),
            "last_ad": sanitize_text(last_ad),
            "last_result": sanitize_text(last_result),
            "pace_seconds": int(pace_seconds),
            "remaining_minutes": max(0, int(remaining_minutes)),
            "window_hours": round(float(window_hours), 2),
            "specs": f"{int(TARGET_OCPUS)} OCPU / {int(TARGET_MEMORY_GB)} GB RAM / {TARGET_BOOT_GB} GB SSD / Ubuntu 24.04 ARM64",
            "run_started_at_utc": self.run_started_at,
        }
        req = urllib.request.Request(
            self.url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
                "User-Agent": "Scroll-Status-Publisher/1.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15):
                pass
        except Exception:
            pass


def ensure_public_subnet(vnet_client: Any, compartment_id: str) -> str:
    """Retorna el OCID de una subnet pública existente o crea VCN + IGW + Route Table + Subnet pública."""
    import oci

    subnets = vnet_client.list_subnets(compartment_id=compartment_id).data
    public_subnets = [
        s
        for s in subnets
        if not s.prohibit_public_ip_on_vnic and s.lifecycle_state == "AVAILABLE"
    ]
    if public_subnets:
        preferred = [s for s in public_subnets if "red-vps" in (s.display_name or "").lower()]
        chosen = preferred[0] if preferred else public_subnets[0]
        register_secret(chosen.id)
        log("Subnet pública existente detectada y lista.", "OK")
        return chosen.id

    log("No existe una subnet pública en la cuenta. Creando VCN + IGW + subnet pública...", "INFO")
    vcn_composite = oci.core.VirtualNetworkClientCompositeOperations(vnet_client)

    vcn = vcn_composite.create_vcn_and_wait_for_state(
        oci.core.models.CreateVcnDetails(
            cidr_blocks=["10.0.0.0/16"],
            compartment_id=compartment_id,
            display_name="Scroll-VCN",
            dns_label="scrollvcn",
        ),
        wait_for_states=[oci.core.models.Vcn.LIFECYCLE_STATE_AVAILABLE],
    ).data
    register_secret(vcn.id)

    igw = vcn_composite.create_internet_gateway_and_wait_for_state(
        oci.core.models.CreateInternetGatewayDetails(
            compartment_id=compartment_id,
            vcn_id=vcn.id,
            display_name="Scroll-IGW",
            is_enabled=True,
        ),
        wait_for_states=[oci.core.models.InternetGateway.LIFECYCLE_STATE_AVAILABLE],
    ).data
    register_secret(igw.id)

    vcn_composite.update_route_table_and_wait_for_state(
        vcn.default_route_table_id,
        oci.core.models.UpdateRouteTableDetails(
            route_rules=[
                oci.core.models.RouteRule(
                    destination="0.0.0.0/0",
                    destination_type="CIDR_BLOCK",
                    network_entity_id=igw.id,
                )
            ]
        ),
        wait_for_states=[oci.core.models.RouteTable.LIFECYCLE_STATE_AVAILABLE],
    )

    subnet = vcn_composite.create_subnet_and_wait_for_state(
        oci.core.models.CreateSubnetDetails(
            cidr_block="10.0.0.0/24",
            compartment_id=compartment_id,
            vcn_id=vcn.id,
            display_name="public-subnet-Scroll",
            dns_label="scrollpub",
            prohibit_public_ip_on_vnic=False,
            route_table_id=vcn.default_route_table_id,
            security_list_ids=[vcn.default_security_list_id],
        ),
        wait_for_states=[oci.core.models.Subnet.LIFECYCLE_STATE_AVAILABLE],
    ).data
    register_secret(subnet.id)
    log("Infraestructura de red pública (VCN + IGW + Subnet) creada correctamente.", "OK")
    return subnet.id


def find_existing_arm_instance(compute_client: Any, compartment_id: str) -> Any | None:
    """Verifica si ya existe una instancia VM.Standard.A1.Flex activa, en aprovisionamiento o detenida."""
    active_states = {"RUNNING", "PROVISIONING", "STARTING", "STOPPING", "STOPPED"}
    for inst in compute_client.list_instances(compartment_id=compartment_id).data:
        if inst.shape == TARGET_SHAPE and inst.lifecycle_state in active_states:
            register_secret(inst.id)
            return inst
    return None


def discover_ubuntu_arm_image(compute_client: Any, compartment_id: str) -> tuple[str, str]:
    """Autodescubre la última imagen oficial Canonical Ubuntu 24.04 ARM64 (no Minimal)."""
    images = compute_client.list_images(
        compartment_id=compartment_id,
        operating_system="Canonical Ubuntu",
        operating_system_version="24.04",
        shape=TARGET_SHAPE,
        sort_by="TIMECREATED",
        sort_order="DESC",
    ).data
    full_images = [img for img in images if "minimal" not in (img.display_name or "").lower()]
    if not full_images:
        raise RuntimeError("No se encontró una imagen Canonical Ubuntu 24.04 ARM64 disponible.")
    chosen = full_images[0]
    register_secret(chosen.id)
    return chosen.id, chosen.display_name


def check_ad_capacity(compute_client: Any, compartment_id: str, ad_name: str) -> str:
    """Consulta liviana de capacidad por AD antes de llamar a launch_instance."""
    import oci

    shape_req = oci.core.models.CreateCapacityReportShapeAvailabilityDetails(
        instance_shape=TARGET_SHAPE,
        instance_shape_config=oci.core.models.CapacityReportInstanceShapeConfig(
            ocpus=TARGET_OCPUS,
            memory_in_gbs=TARGET_MEMORY_GB,
        ),
    )
    report = compute_client.create_compute_capacity_report(
        oci.core.models.CreateComputeCapacityReportDetails(
            compartment_id=compartment_id,
            availability_domain=ad_name,
            shape_availabilities=[shape_req],
        )
    ).data
    availabilities = report.shape_availabilities or []
    if not availabilities:
        return "UNKNOWN"
    return str(availabilities[0].availability_status or "UNKNOWN").upper()


def run(max_hours_override: float | None = None, check_only: bool = False) -> int:
    import oci

    bundle = load_bundle_from_env()
    effective_hours = compute_effective_hours(bundle, max_hours_override)
    cfg = build_oci_config(bundle)
    compartment_id = cfg["tenancy"]
    ssh_pub_key = str(bundle["ssh_pub"]).strip()

    status_pub = StatusPublisher()

    identity_client = oci.identity.IdentityClient(cfg)
    compute_client = oci.core.ComputeClient(
        cfg,
        retry_strategy=oci.retry.NoneRetryStrategy(),
        circuit_breaker_strategy=oci.circuit_breaker.NoCircuitBreakerStrategy(),
    )
    vnet_client = oci.core.VirtualNetworkClient(cfg)

    # 1. Idempotencia: comprobar si ya existe una instancia ARM en la cuenta
    existing = find_existing_arm_instance(compute_client, compartment_id)
    if existing is not None:
        ad_short = short_ad_name(existing.availability_domain or "")
        log(
            f"Idempotencia: ya existe una instancia {TARGET_SHAPE} en estado {existing.lifecycle_state} ({ad_short}). Finalizando sin duplicar.",
            "OK",
        )
        if not check_only:
            status_pub.publish(
                state="ALREADY_EXISTS",
                run_attempts=0,
                rate_limits_429=0,
                last_ad=ad_short,
                last_result=f"Instancia activa ({existing.lifecycle_state})",
                pace_seconds=BASE_WAIT_SECONDS,
                remaining_minutes=0,
                window_hours=effective_hours,
            )
        return 0

    # 2. Autodescubrir Availability Domains, imagen Ubuntu 24.04 ARM y subnet pública
    ads = [ad.name for ad in identity_client.list_availability_domains(compartment_id).data]
    if not ads:
        raise RuntimeError("No se encontraron Availability Domains en la región configurada.")

    image_id, image_name = discover_ubuntu_arm_image(compute_client, compartment_id)
    subnet_id = ensure_public_subnet(vnet_client, compartment_id)

    log(
        f"Recursos listos | ADs: {len(ads)} ({', '.join(short_ad_name(a) for a in ads)}) | "
        f"Imagen: {image_name} | Objetivo: {int(TARGET_OCPUS)} OCPU / {int(TARGET_MEMORY_GB)} GB RAM / {TARGET_BOOT_GB} GB SSD | "
        f"Ventana máx: {effective_hours:.2f}h",
        "OK",
    )

    if check_only:
        cap_statuses = [f"{short_ad_name(a)}={check_ad_capacity(compute_client, compartment_id, a)}" for a in ads]
        log(f"Capacity report (--check-only): {', '.join(cap_statuses)}", "OK")
        log("Modo --check-only completado sin lanzar instancia.", "OK")
        return 0

    # 3. Bucle de búsqueda rotando ADs con gate CapacityReport y auto-ajuste anti-429
    deadline = time.monotonic() + (effective_hours * 3600.0)
    active_ads = list(ads)
    attempts = 0
    rate_limits_429 = 0
    ad_index = 0
    current_base_wait = BASE_WAIT_SECONDS
    rate_limit_wait = 120
    last_ad_short = short_ad_name(active_ads[0])

    status_pub.publish(
        state="SEARCHING",
        run_attempts=0,
        rate_limits_429=0,
        last_ad=last_ad_short,
        last_result="Iniciando ciclo de búsqueda (CapacityReport gate)...",
        pace_seconds=current_base_wait,
        remaining_minutes=int(effective_hours * 60),
        window_hours=effective_hours,
    )

    while time.monotonic() < deadline and active_ads:
        ad_name = active_ads[ad_index % len(active_ads)]
        ad_short = short_ad_name(ad_name)
        last_ad_short = ad_short
        ad_index += 1
        attempts += 1
        rem_min = max(0, int((deadline - time.monotonic()) / 60))

        try:
            # Gate liviano de solo lectura antes de llamar a launch_instance
            cap_status = check_ad_capacity(compute_client, compartment_id, ad_name)

            if cap_status == "HARDWARE_NOT_SUPPORTED":
                log(f"{ad_short} reporta HARDWARE_NOT_SUPPORTED para {TARGET_SHAPE}; se excluye de la rotación.", "WARN")
                active_ads = [a for a in active_ads if a != ad_name]
                continue

            if cap_status == "OUT_OF_HOST_CAPACITY":
                rate_limit_wait = 120
                wait_s = max(30, current_base_wait + random.randint(JITTER_MIN, JITTER_MAX))
                log(
                    f"Intento #{attempts} en {ad_short}: sin capacidad (CapacityReport). Próximo intento en {wait_s}s (restan {rem_min} min).",
                    "WARN",
                )
                if attempts == 1 or attempts % 5 == 0:
                    status_pub.publish(
                        state="SEARCHING",
                        run_attempts=attempts,
                        rate_limits_429=rate_limits_429,
                        last_ad=ad_short,
                        last_result="Sin capacidad disponible (CapacityReport)",
                        pace_seconds=current_base_wait,
                        remaining_minutes=rem_min,
                        window_hours=effective_hours,
                    )
                remaining_s = deadline - time.monotonic()
                if remaining_s <= 0:
                    break
                time.sleep(min(wait_s, remaining_s))
                continue

            # Solo cuando CapacityReport indica AVAILABLE (o UNKNOWN) intentamos launch_instance
            log(f"Intento #{attempts} en {ad_short}: CapacityReport={cap_status}. Lanzando instancia...", "OK")
            launch_details = oci.core.models.LaunchInstanceDetails(
                availability_domain=ad_name,
                compartment_id=compartment_id,
                display_name=INSTANCE_DISPLAY_NAME,
                shape=TARGET_SHAPE,
                shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
                    ocpus=TARGET_OCPUS,
                    memory_in_gbs=TARGET_MEMORY_GB,
                ),
                source_details=oci.core.models.InstanceSourceViaImageDetails(
                    source_type="image",
                    image_id=image_id,
                    boot_volume_size_in_gbs=TARGET_BOOT_GB,
                    boot_volume_vpus_per_gb=TARGET_BOOT_VPU,
                ),
                create_vnic_details=oci.core.models.CreateVnicDetails(
                    subnet_id=subnet_id,
                    assign_public_ip=True,
                    assign_private_dns_record=True,
                ),
                metadata={"ssh_authorized_keys": ssh_pub_key},
                instance_options=oci.core.models.InstanceOptions(
                    are_legacy_imds_endpoints_disabled=True
                ),
            )

            created = compute_client.launch_instance(launch_details).data
            register_secret(created.id)
            log(
                f"VPS {TARGET_SHAPE} ({int(TARGET_OCPUS)} OCPU / {int(TARGET_MEMORY_GB)} GB / {TARGET_BOOT_GB} GB) "
                f"creada con éxito en {ad_short} tras {attempts} intento(s). "
                "Revisá la IP pública de forma privada en Oracle Cloud Console (omitida en logs públicos por seguridad).",
                "OK",
            )
            status_pub.publish(
                state="FOUND",
                run_attempts=attempts,
                rate_limits_429=rate_limits_429,
                last_ad=ad_short,
                last_result=f"VPS creada con éxito en {ad_short} (consultá la IP en Oracle Cloud Console)",
                pace_seconds=current_base_wait,
                remaining_minutes=0,
                window_hours=effective_hours,
            )
            send_webhook_notification(
                f"Scroll: VPS Oracle Always Free creada con éxito en {ad_short} "
                f"({int(TARGET_OCPUS)} OCPU / {int(TARGET_MEMORY_GB)} GB RAM / {TARGET_BOOT_GB} GB SSD, Ubuntu 24.04 ARM64) "
                f"tras {attempts} intento(s). Consultá la IP pública en Oracle Cloud Console."
            )
            return 0

        except oci.exceptions.ServiceError as exc:
            msg_raw = (exc.message or "").strip()
            msg_lower = msg_raw.lower()
            code = (exc.code or "").strip()
            code_lower = code.lower()

            if "out of host capacity" in msg_lower or "out of capacity" in msg_lower:
                rate_limit_wait = 120
                wait_s = max(30, current_base_wait + random.randint(JITTER_MIN, JITTER_MAX))
                log(
                    f"Intento #{attempts} en {ad_short}: sin capacidad al lanzar (Out of host capacity). Próximo en {wait_s}s (restan {rem_min} min).",
                    "WARN",
                )
                if attempts == 1 or attempts % 5 == 0:
                    status_pub.publish(
                        state="SEARCHING",
                        run_attempts=attempts,
                        rate_limits_429=rate_limits_429,
                        last_ad=ad_short,
                        last_result="Sin capacidad disponible (Out of host capacity)",
                        pace_seconds=current_base_wait,
                        remaining_minutes=rem_min,
                        window_hours=effective_hours,
                    )
                remaining_s = deadline - time.monotonic()
                if remaining_s <= 0:
                    break
                time.sleep(min(wait_s, remaining_s))

            elif exc.status == 429 or "toomanyrequests" in code_lower:
                rate_limits_429 += 1
                current_base_wait = min(MAX_ADAPTIVE_WAIT_SECONDS, current_base_wait + 15)
                log(
                    f"Intento #{attempts} en {ad_short}: 429 TooManyRequests. Pausa de {rate_limit_wait}s y ritmo ajustado a ~{current_base_wait}s.",
                    "WARN",
                )
                status_pub.publish(
                    state="SEARCHING",
                    run_attempts=attempts,
                    rate_limits_429=rate_limits_429,
                    last_ad=ad_short,
                    last_result=f"429 TooManyRequests (ritmo ajustado a ~{current_base_wait}s)",
                    pace_seconds=current_base_wait,
                    remaining_minutes=rem_min,
                    window_hours=effective_hours,
                )
                remaining_s = deadline - time.monotonic()
                if remaining_s <= 0:
                    break
                time.sleep(min(rate_limit_wait, remaining_s))
                rate_limit_wait = min(300, rate_limit_wait + 60)

            elif code_lower in ("limitexceeded", "quotaexceeded"):
                existing_now = find_existing_arm_instance(compute_client, compartment_id)
                if existing_now is not None:
                    found_ad = short_ad_name(existing_now.availability_domain or "")
                    log(
                        f"Instancia {TARGET_SHAPE} detectada tras {code} ({found_ad}). Finalizando limpio.",
                        "OK",
                    )
                    status_pub.publish(
                        state="FOUND",
                        run_attempts=attempts,
                        rate_limits_429=rate_limits_429,
                        last_ad=found_ad,
                        last_result=f"VPS detectada activa en {found_ad}",
                        pace_seconds=current_base_wait,
                        remaining_minutes=0,
                        window_hours=effective_hours,
                    )
                    return 0
                log(f"Detenido por límite/cuota ({exc.status} {code}): {msg_raw}", "ERR")
                status_pub.publish(
                    state="ERROR",
                    run_attempts=attempts,
                    rate_limits_429=rate_limits_429,
                    last_ad=ad_short,
                    last_result=f"Límite/cuota ({exc.status} {code})",
                    pace_seconds=current_base_wait,
                    remaining_minutes=rem_min,
                    window_hours=effective_hours,
                )
                return 1

            elif exc.status in (401, 404) or code_lower == "invalidparameter":
                log(f"Error no reintentable ({exc.status} {code}): {msg_raw}", "ERR")
                status_pub.publish(
                    state="ERROR",
                    run_attempts=attempts,
                    rate_limits_429=rate_limits_429,
                    last_ad=ad_short,
                    last_result=f"Error {exc.status} ({code})",
                    pace_seconds=current_base_wait,
                    remaining_minutes=rem_min,
                    window_hours=effective_hours,
                )
                return 1

            else:
                wait_s = max(45, current_base_wait + 15)
                log(
                    f"Respuesta inesperada en {ad_short} ({exc.status} {code}): {msg_raw}. Reintentando en {wait_s}s.",
                    "WARN",
                )
                remaining_s = deadline - time.monotonic()
                if remaining_s <= 0:
                    break
                time.sleep(min(wait_s, remaining_s))

        except Exception as exc:
            log(f"Error transitorio de red: {type(exc).__name__}. Reintentando en 60s.", "WARN")
            remaining_s = deadline - time.monotonic()
            if remaining_s <= 0:
                break
            time.sleep(min(60, remaining_s))

    status_pub.publish(
        state="WAITING_NEXT_CYCLE",
        run_attempts=attempts,
        rate_limits_429=rate_limits_429,
        last_ad=last_ad_short,
        last_result=f"Ciclo completado ({attempts} intentos sin cupo). Próximo ciclo automático en breve.",
        pace_seconds=current_base_wait,
        remaining_minutes=0,
        window_hours=effective_hours,
    )
    log(
        f"Ventana de {effective_hours:.2f}h finalizada tras {attempts} intentos sin cupo libre. "
        "El próximo ciclo programado retomará automáticamente.",
        "INFO",
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scroll - Provisionador blindado Oracle Cloud Always Free (VM.Standard.A1.Flex)"
    )
    parser.add_argument(
        "--max-hours",
        type=float,
        default=None,
        help="Tope opcional de horas para esta ejecución (siempre limitado a máx. 5.5h).",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Valida credenciales y recursos descubiertos sin lanzar instancia.",
    )
    args = parser.parse_args()

    try:
        return run(max_hours_override=args.max_hours, check_only=args.check_only)
    except Exception as exc:
        log(f"Error fatal: {exc}", "ERR")
        return 1


if __name__ == "__main__":
    sys.exit(main())
