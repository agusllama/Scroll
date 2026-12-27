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
from dataclasses import dataclass
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any
import uuid

TARGET_SHAPE = "VM.Standard.A1.Flex"
TARGET_OCPUS = 2.0
TARGET_MEMORY_GB = 12.0
TARGET_BOOT_GB = 200
TARGET_BOOT_VPU = 10
INSTANCE_DISPLAY_NAME = "scroll-ampere-ubuntu"


@dataclass(frozen=True)
class TierSpec:
    name: str
    ocpus: float
    memory_in_gbs: float
    boot_volume_gb: int
    boot_volume_vpus: int


DEFAULT_CASCADE_TIERS: tuple[TierSpec, ...] = (
    TierSpec(
        name="2c-12g",
        ocpus=TARGET_OCPUS,
        memory_in_gbs=TARGET_MEMORY_GB,
        boot_volume_gb=TARGET_BOOT_GB,
        boot_volume_vpus=TARGET_BOOT_VPU,
    ),
    TierSpec(
        name="1c-6g",
        ocpus=1.0,
        memory_in_gbs=6.0,
        boot_volume_gb=100,
        boot_volume_vpus=TARGET_BOOT_VPU,
    ),
    TierSpec(
        name="1c-4g",
        ocpus=1.0,
        memory_in_gbs=4.0,
        boot_volume_gb=50,
        boot_volume_vpus=TARGET_BOOT_VPU,
    ),
)

VALID_MODES = ("cascade", "primary-only", "fallback-only")
VALID_STRATEGIES = ("hybrid", "capacity-report", "direct")

MAX_WINDOW_HOURS = 5.5
BASE_WAIT_SECONDS = 12
MIN_WAIT_SECONDS = 9
MAX_ADAPTIVE_WAIT_SECONDS = 60
JITTER_MIN = -2
JITTER_MAX = 3
INITIAL_RATE_LIMIT_WAIT_SECONDS = 60
MAX_RATE_LIMIT_WAIT_SECONDS = 240
RATE_LIMIT_STEP_SECONDS = 45
PACE_RECOVERY_STREAK = 20
PACE_RECOVERY_STEP_SECONDS = 5
TOP_OF_HOUR_AVOID_UNTIL_SECOND = 45
DIRECT_PROBE_AD_COOLDOWN_SECONDS = 840.0
DIRECT_PROBE_429_COOLDOWN_SECONDS = 1500.0
DIRECT_PROBE_INITIAL_WARMUP_SECONDS = 60.0
DIRECT_PROBE_MIN_GLOBAL_GAP_SECONDS = 180.0
DIRECT_PROBE_INTER_TIER_DELAY_SECONDS = 1.0
STATUS_PUBLISH_INTERVAL_SECONDS = 240.0
COMPUTE_CLIENT_TIMEOUT = (10.0, 45.0)

_CAPACITY_STATUS_PRIORITY: dict[str, int] = {
    "HARDWARE_NOT_SUPPORTED": 0,
    "OUT_OF_HOST_CAPACITY": 1,
    "UNKNOWN": 2,
    "AVAILABLE": 3,
}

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
        specs: str | None = None,
    ) -> None:
        if not self.enabled:
            return
        default_specs = (
            f"{int(TARGET_OCPUS)} OCPU / {int(TARGET_MEMORY_GB)} GB RAM / "
            f"{TARGET_BOOT_GB} GB SSD / Ubuntu 24.04 ARM64"
        )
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
            "specs": sanitize_text(specs if specs is not None else default_specs),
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
    active_states = {
        "RUNNING",
        "PROVISIONING",
        "STARTING",
        "STOPPING",
        "STOPPED",
        "CREATING_IMAGE",
        "MOVING",
    }
    page: str | None = None
    seen_pages: set[str] = set()
    while True:
        kwargs: dict[str, Any] = {"compartment_id": compartment_id}
        if page is not None:
            kwargs["page"] = page
        resp = compute_client.list_instances(**kwargs)
        for inst in resp.data or []:
            if inst.shape == TARGET_SHAPE and inst.lifecycle_state in active_states:
                register_secret(inst.id)
                return inst
        has_next = getattr(resp, "has_next_page", False) is True
        next_page = getattr(resp, "next_page", None)
        if has_next and isinstance(next_page, str) and bool(next_page) and next_page not in seen_pages:
            seen_pages.add(next_page)
            page = next_page
        else:
            break
    return None


def discover_ubuntu_arm_image(compute_client: Any, compartment_id: str) -> tuple[str, str]:
    """Autodescubre la última imagen oficial Canonical Ubuntu 24.04 ARM64 (no Minimal ni GPU)."""
    images = compute_client.list_images(
        compartment_id=compartment_id,
        operating_system="Canonical Ubuntu",
        operating_system_version="24.04",
        shape=TARGET_SHAPE,
        sort_by="TIMECREATED",
        sort_order="DESC",
    ).data
    full_images = [
        img
        for img in (images or [])
        if "minimal" not in (img.display_name or "").lower()
        and "gpu" not in (img.display_name or "").lower()
    ]
    if not full_images:
        raise RuntimeError("No se encontró una imagen Canonical Ubuntu 24.04 ARM64 disponible.")
    chosen = full_images[0]
    register_secret(chosen.id)
    return chosen.id, chosen.display_name


def resolve_tiers(mode: str) -> tuple[TierSpec, ...]:
    """Devuelve la secuencia ordenada de tiers para el modo elegido."""
    normalized = (mode or "cascade").strip().lower()
    if normalized == "cascade":
        return DEFAULT_CASCADE_TIERS
    if normalized == "primary-only":
        return (DEFAULT_CASCADE_TIERS[0],)
    if normalized == "fallback-only":
        return DEFAULT_CASCADE_TIERS[1:]
    raise ValueError(f"Modo inválido '{mode}'. Opciones válidas: {', '.join(VALID_MODES)}")


def resolve_strategy(strategy: str) -> str:
    """Valida y normaliza la estrategia de sondeo."""
    normalized = (strategy or "hybrid").strip().lower()
    if normalized in VALID_STRATEGIES:
        return normalized
    raise ValueError(f"Estrategia inválida '{strategy}'. Opciones válidas: {', '.join(VALID_STRATEGIES)}")


def format_specs_summary(tiers: tuple[TierSpec, ...] | list[TierSpec], winner: TierSpec | None = None) -> str:
    """Formatea un resumen compacto (<=120 chars) para logs y Cloudflare Worker."""
    if winner is not None:
        return (
            f"{int(winner.ocpus)} OCPU / {int(winner.memory_in_gbs)} GB RAM / "
            f"{winner.boot_volume_gb} GB SSD / Ubuntu 24.04 ARM64"
        )
    if len(tiers) > 1:
        parts = " -> ".join(
            f"{int(t.ocpus)}c/{int(t.memory_in_gbs)}G ({t.boot_volume_gb}G)" for t in tiers
        )
        return f"Cascada: {parts} | Ubuntu 24.04 ARM"
    only = tiers[0]
    return (
        f"{int(only.ocpus)} OCPU / {int(only.memory_in_gbs)} GB RAM / "
        f"{only.boot_volume_gb} GB SSD / Ubuntu 24.04 ARM64"
    )


def parse_capacity_report(
    shape_availabilities: list[Any] | None, tiers: tuple[TierSpec, ...] | list[TierSpec]
) -> dict[str, str]:
    """Mapea resultados del CapacityReport por (ocpus, memory_in_gbs) priorizando el mejor estado."""
    by_shape: dict[tuple[int, int], str] = {}
    for item in shape_availabilities or []:
        cfg = getattr(item, "instance_shape_config", None)
        if cfg is None or getattr(cfg, "ocpus", None) is None or getattr(cfg, "memory_in_gbs", None) is None:
            continue
        key = (round(float(cfg.ocpus)), round(float(cfg.memory_in_gbs)))
        raw_status = str(getattr(item, "availability_status", None) or "").strip().upper()
        status = raw_status if raw_status in _CAPACITY_STATUS_PRIORITY else "UNKNOWN"
        prev = by_shape.get(key)
        if prev is None or _CAPACITY_STATUS_PRIORITY[status] > _CAPACITY_STATUS_PRIORITY[prev]:
            by_shape[key] = status

    result: dict[str, str] = {}
    for tier in tiers:
        key = (round(float(tier.ocpus)), round(float(tier.memory_in_gbs)))
        result[tier.name] = by_shape.get(key, "UNKNOWN")
    return result


def is_capacity_error(exc: Any) -> bool:
    """Detecta errores de falta de capacidad tanto por código como por mensaje."""
    code_lower = str(getattr(exc, "code", None) or "").strip().lower()
    msg_lower = str(getattr(exc, "message", None) or "").strip().lower()
    return (
        code_lower in ("outofhostcapacity", "outofcapacity")
        or "out of host capacity" in msg_lower
        or "out of capacity" in msg_lower
    )


def is_rate_limit_error(exc: Any) -> bool:
    """Detecta errores 429 / TooManyRequests por status HTTP, código o mensaje."""
    status = getattr(exc, "status", None)
    code_lower = str(getattr(exc, "code", None) or "").strip().lower()
    msg_lower = str(getattr(exc, "message", None) or "").strip().lower()
    return status == 429 or "toomanyrequests" in code_lower or "too many requests" in msg_lower


def is_limit_error(exc: Any) -> bool:
    """Detecta errores de límite o cuota alcanzada."""
    code_lower = str(getattr(exc, "code", None) or "").strip().lower()
    return code_lower in ("limitexceeded", "quotaexceeded")


def compute_sleep_seconds(
    base_wait: int, now_utc: datetime | None = None, rng: Any = random
) -> int:
    """Calcula espera con jitter y desvía llamadas que caerían en el pico :59:58-:00:44 UTC."""
    wait_s = max(MIN_WAIT_SECONDS, int(base_wait) + rng.randint(JITTER_MIN, JITTER_MAX))
    ref_now = now_utc if now_utc is not None else datetime.now(timezone.utc)
    next_utc = ref_now + timedelta(seconds=wait_s)
    if next_utc.minute == 59 and next_utc.second >= 58:
        wait_s += (60 - next_utc.second) + TOP_OF_HOUR_AVOID_UNTIL_SECOND + rng.randint(2, 10)
    elif next_utc.minute == 0 and next_utc.second < TOP_OF_HOUR_AVOID_UNTIL_SECOND:
        wait_s += (TOP_OF_HOUR_AVOID_UNTIL_SECOND - next_utc.second) + rng.randint(2, 10)
    return wait_s


def apply_rate_limit_backoff(
    current_base_wait: int,
    rate_limit_wait: int,
    now_utc: datetime | None = None,
    rng: Any = random,
) -> tuple[int, int, int]:
    """Aplica backoff AIMD ante 429, con penalización suave si ocurrió en el pico :00/:01 UTC."""
    ref_now = now_utc if now_utc is not None else datetime.now(timezone.utc)
    penalty = 5 if ref_now.minute in (0, 1) else 10
    new_base = min(MAX_ADAPTIVE_WAIT_SECONDS, int(current_base_wait) + penalty)
    pause_s = int(rate_limit_wait) + rng.randint(0, 15)
    next_rl_wait = min(MAX_RATE_LIMIT_WAIT_SECONDS, int(rate_limit_wait) + RATE_LIMIT_STEP_SECONDS)
    return new_base, pause_s, next_rl_wait


def maybe_recover_pace(current_base_wait: int, clean_streak: int) -> tuple[int, int, bool]:
    """Reduce gradualmente el ritmo base tras una racha limpia de intentos sin 429."""
    if current_base_wait > BASE_WAIT_SECONDS and clean_streak >= PACE_RECOVERY_STREAK:
        return max(BASE_WAIT_SECONDS, current_base_wait - PACE_RECOVERY_STEP_SECONDS), 0, True
    return current_base_wait, clean_streak, False


def should_run_direct_probe(
    strategy: str,
    ad_name: str,
    now_mono: float,
    ad_checked_by_capacity: bool,
    ad_next_allowed_mono: float,
    last_global_probe_mono: float | None,
    current_base_wait: int,
) -> bool:
    """Decide si este ciclo ejecuta sonda directa con launch_instance respetando cooldowns por AD."""
    if strategy == "direct":
        return True
    if strategy == "capacity-report":
        return False
    return (
        bool(ad_name)
        and ad_checked_by_capacity
        and current_base_wait <= (BASE_WAIT_SECONDS + 10)
        and now_mono >= ad_next_allowed_mono
        and (
            last_global_probe_mono is None
            or (now_mono - last_global_probe_mono) >= DIRECT_PROBE_MIN_GLOBAL_GAP_SECONDS
        )
    )


def select_direct_probe_tiers(
    tiers: tuple[TierSpec, ...] | list[TierSpec],
    probe_index: int,
) -> list[TierSpec]:
    """En modo hybrid dispara 1 solo tier por sonda rotando los tiers elegibles (evita 429)."""
    if not tiers:
        return []
    return [tiers[probe_index % len(tiers)]]


def select_launch_candidates(
    status_by_tier: dict[str, str], tiers: tuple[TierSpec, ...] | list[TierSpec]
) -> tuple[list[TierSpec], bool]:
    """Selecciona en orden de prioridad los tiers elegibles y señala si todos son no soportados."""
    candidates: list[TierSpec] = []
    unsupported_count = 0
    for tier in tiers:
        st = str(status_by_tier.get(tier.name, "UNKNOWN")).upper()
        if st == "HARDWARE_NOT_SUPPORTED":
            unsupported_count += 1
        elif st in ("AVAILABLE", "UNKNOWN"):
            candidates.append(tier)
    all_unsupported = bool(tiers) and unsupported_count == len(tiers)
    return candidates, all_unsupported


def check_ad_capacity_cascade(
    compute_client: Any,
    compartment_id: str,
    ad_name: str,
    tiers: tuple[TierSpec, ...] | list[TierSpec],
) -> dict[str, str]:
    """Consulta liviana de capacidad multi-tier en una sola llamada por AD."""
    import oci

    shape_reqs = [
        oci.core.models.CreateCapacityReportShapeAvailabilityDetails(
            instance_shape=TARGET_SHAPE,
            instance_shape_config=oci.core.models.CapacityReportInstanceShapeConfig(
                ocpus=tier.ocpus,
                memory_in_gbs=tier.memory_in_gbs,
            ),
        )
        for tier in tiers
    ]
    report = compute_client.create_compute_capacity_report(
        oci.core.models.CreateComputeCapacityReportDetails(
            compartment_id=compartment_id,
            availability_domain=ad_name,
            shape_availabilities=shape_reqs,
        )
    ).data
    return parse_capacity_report(report.shape_availabilities, tiers)


def attempt_cascade_launch(
    compute_client: Any,
    compartment_id: str,
    ad_name: str,
    ad_short: str,
    image_id: str,
    subnet_id: str,
    ssh_pub_key: str,
    candidates: list[TierSpec],
    attempts: int,
    inter_tier_delay_seconds: float = 0.0,
    deadline: float | None = None,
) -> tuple[Any | None, TierSpec | None, Exception | None]:
    """Intenta lanzar los candidatos en orden estricto de prioridad con fallback seguro.

    Retorna `(created, tier, None)` si creó la instancia, `(existing, None, None)` si
    detectó una instancia ya existente tras `LimitExceeded` en un tier intermedio, o
    `(None, None, last_oohc_exc)` si todos los candidatos devolvieron falta de capacidad.
    """
    import oci

    last_oohc_exc: Exception | None = None

    for idx, tier in enumerate(candidates):
        if idx > 0 and deadline is not None and deadline <= time.monotonic():
            return None, None, last_oohc_exc

        has_smaller_remaining = idx < (len(candidates) - 1)
        launch_details = oci.core.models.LaunchInstanceDetails(
            availability_domain=ad_name,
            compartment_id=compartment_id,
            display_name=INSTANCE_DISPLAY_NAME,
            shape=TARGET_SHAPE,
            shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
                ocpus=tier.ocpus,
                memory_in_gbs=tier.memory_in_gbs,
            ),
            source_details=oci.core.models.InstanceSourceViaImageDetails(
                source_type="image",
                image_id=image_id,
                boot_volume_size_in_gbs=tier.boot_volume_gb,
                boot_volume_vpus_per_gb=tier.boot_volume_vpus,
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

        try:
            created = compute_client.launch_instance(
                launch_details, opc_retry_token=uuid.uuid4().hex
            ).data
            return created, tier, None

        except oci.exceptions.ServiceError as exc:
            msg_raw = (exc.message or "").strip()
            code = (exc.code or "").strip()

            # 429 tiene prioridad estricta sobre cualquier otro clasificador
            if is_rate_limit_error(exc):
                raise

            if is_capacity_error(exc):
                last_oohc_exc = exc
                if has_smaller_remaining:
                    next_tier = candidates[idx + 1]
                    log(
                        f"Intento #{attempts} en {ad_short}: tier {tier.name} sin capacidad al lanzar; "
                        f"probando fallback {next_tier.name} en este mismo ciclo.",
                        "WARN",
                    )
                    if inter_tier_delay_seconds > 0:
                        if deadline is not None:
                            remaining_s = deadline - time.monotonic()
                            if remaining_s <= 0:
                                return None, None, last_oohc_exc
                            time.sleep(min(inter_tier_delay_seconds, remaining_s))
                        else:
                            time.sleep(inter_tier_delay_seconds)
                    continue
                return None, None, last_oohc_exc

            if is_limit_error(exc):
                # En el último candidato dejamos la verificación única en run()
                if not has_smaller_remaining:
                    raise
                try:
                    existing_now = find_existing_arm_instance(compute_client, compartment_id)
                except Exception:
                    existing_now = None
                if existing_now is not None:
                    # winner=None evita reportar boot_volume_gb del tier fallido
                    return existing_now, None, None

                next_tier = candidates[idx + 1]
                log(
                    f"Intento #{attempts} en {ad_short}: {code} en tier {tier.name} ({msg_raw}); "
                    f"intentando tier menor {next_tier.name}.",
                    "WARN",
                )
                if inter_tier_delay_seconds > 0:
                    if deadline is not None:
                        remaining_s = deadline - time.monotonic()
                        if remaining_s <= 0:
                            return None, None, last_oohc_exc
                        time.sleep(min(inter_tier_delay_seconds, remaining_s))
                    else:
                        time.sleep(inter_tier_delay_seconds)
                continue

            raise

    return None, None, last_oohc_exc


def run(
    max_hours_override: float | None = None,
    check_only: bool = False,
    mode: str = "cascade",
    strategy: str = "hybrid",
) -> int:
    import oci

    strategy = resolve_strategy(strategy)
    tiers = resolve_tiers(mode)
    specs_summary = format_specs_summary(tiers)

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
        timeout=COMPUTE_CLIENT_TIMEOUT,
    )
    vnet_client = oci.core.VirtualNetworkClient(cfg)

    def _instance_specs(inst: Any) -> str:
        sc = getattr(inst, "shape_config", None)
        if sc is not None and getattr(sc, "ocpus", None) and getattr(sc, "memory_in_gbs", None):
            return (
                f"{int(round(float(sc.ocpus)))} OCPU / {int(round(float(sc.memory_in_gbs)))} GB RAM / "
                "Ubuntu 24.04 ARM64"
            )
        return specs_summary

    # 1. Idempotencia: comprobar si ya existe una instancia ARM en la cuenta
    existing = find_existing_arm_instance(compute_client, compartment_id)
    if existing is not None:
        ad_short = short_ad_name(existing.availability_domain or "")
        existing_specs = _instance_specs(existing)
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
                specs=existing_specs,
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
        f"Imagen: {image_name} | Modo: {mode} | Estrategia: {strategy} | "
        f"Ritmo base: ~{BASE_WAIT_SECONDS}s | Objetivo: {specs_summary} | "
        f"Ventana máx: {effective_hours:.2f}h",
        "OK",
    )

    if check_only:
        cap_reports = []
        for a in ads:
            st_map = check_ad_capacity_cascade(compute_client, compartment_id, a, tiers)
            tier_desc = ", ".join(f"{t.name}={st_map[t.name]}" for t in tiers)
            cap_reports.append(f"{short_ad_name(a)}[{tier_desc}]")
        log(f"Capacity report cascada (--check-only): {' | '.join(cap_reports)}", "OK")
        log("Modo --check-only completado sin lanzar instancia.", "OK")
        return 0

    # 3. Bucle de búsqueda rotando ADs con CapacityReport (12s) y sondas directas desacopladas por AD
    start_mono = time.monotonic()
    deadline = start_mono + (effective_hours * 3600.0)
    active_ads = list(ads)
    unsupported_tiers_by_ad: dict[str, set[str]] = {}
    capacity_checked_ads: set[str] = set()
    probe_next_allowed_by_ad: dict[str, float] = {
        ad: start_mono + DIRECT_PROBE_INITIAL_WARMUP_SECONDS for ad in active_ads
    }
    probe_count_by_ad: dict[str, int] = {ad: 0 for ad in active_ads}
    last_global_probe_ts: float | None = None
    attempts = 0
    rate_limits_429 = 0
    ad_index = 0
    current_base_wait = BASE_WAIT_SECONDS
    rate_limit_wait = INITIAL_RATE_LIMIT_WAIT_SECONDS
    recovery_streak = 0
    last_ad_short = short_ad_name(active_ads[0])

    status_pub.publish(
        state="SEARCHING",
        run_attempts=0,
        rate_limits_429=0,
        last_ad=last_ad_short,
        last_result=f"Iniciando ciclo de búsqueda ({strategy})...",
        pace_seconds=current_base_wait,
        remaining_minutes=int(effective_hours * 60),
        window_hours=effective_hours,
        specs=specs_summary,
    )
    last_status_pub_ts = time.monotonic()

    def _maybe_publish_searching(ad_s: str, result_msg: str, rem_m: int, force: bool = False) -> None:
        nonlocal last_status_pub_ts
        now_mono = time.monotonic()
        if force or attempts == 1 or (now_mono - last_status_pub_ts) >= STATUS_PUBLISH_INTERVAL_SECONDS:
            status_pub.publish(
                state="SEARCHING",
                run_attempts=attempts,
                rate_limits_429=rate_limits_429,
                last_ad=ad_s,
                last_result=result_msg,
                pace_seconds=current_base_wait,
                remaining_minutes=rem_m,
                window_hours=effective_hours,
                specs=specs_summary,
            )
            last_status_pub_ts = now_mono

    def _confirm_existing_after_error(ad_s: str, reason: str, include_reason_in_status: bool = True) -> bool:
        try:
            existing_found = find_existing_arm_instance(compute_client, compartment_id)
        except Exception:
            return False
        if existing_found is None:
            return False
        found_ad = short_ad_name(getattr(existing_found, "availability_domain", None) or ad_s)
        found_specs = _instance_specs(existing_found)
        log(
            f"Instancia {TARGET_SHAPE} confirmada activa en {found_ad} tras {reason}.",
            "OK",
        )
        last_res = (
            f"VPS detectada activa en {found_ad} (tras {reason})"
            if include_reason_in_status
            else f"VPS detectada activa en {found_ad}"
        )
        status_pub.publish(
            state="FOUND",
            run_attempts=attempts,
            rate_limits_429=rate_limits_429,
            last_ad=found_ad,
            last_result=last_res,
            pace_seconds=current_base_wait,
            remaining_minutes=0,
            window_hours=effective_hours,
            specs=found_specs,
        )
        send_webhook_notification(
            f"Scroll: VPS Oracle Always Free confirmada activa en {found_ad} ({found_specs}) "
            f"tras {attempts} intento(s). Consultá la IP pública en Oracle Cloud Console."
        )
        return True

    while time.monotonic() < deadline and active_ads:
        current_pos = ad_index % len(active_ads)
        ad_name = active_ads[current_pos]
        ad_short = short_ad_name(ad_name)
        last_ad_short = ad_short
        ad_index += 1
        attempts += 1
        rem_min = max(0, int((deadline - time.monotonic()) / 60))
        attempted_launch_this_cycle = False
        is_direct_probe = False
        probe_tiers: list[TierSpec] = []
        eligible_for_ad: list[TierSpec] = list(tiers)

        try:
            now_mono = time.monotonic()
            if should_run_direct_probe(
                strategy,
                ad_name,
                now_mono,
                ad_name in capacity_checked_ads,
                probe_next_allowed_by_ad.get(ad_name, 0.0),
                last_global_probe_ts,
                current_base_wait,
            ):
                unsup_set = unsupported_tiers_by_ad.get(ad_name, set())
                eligible_for_ad = [t for t in tiers if t.name not in unsup_set]
                if not eligible_for_ad:
                    log(
                        f"{ad_short} no tiene tiers elegibles conocidos; se excluye de la rotación.",
                        "WARN",
                    )
                    active_ads = [a for a in active_ads if a != ad_name]
                    ad_index = current_pos
                    continue

                is_direct_probe = True
                if strategy == "direct":
                    probe_tiers = list(eligible_for_ad)
                    inter_tier_delay = DIRECT_PROBE_INTER_TIER_DELAY_SECONDS
                else:
                    ad_probe_idx = probe_count_by_ad.get(ad_name, 0)
                    probe_tiers = select_direct_probe_tiers(eligible_for_ad, ad_probe_idx)
                    probe_count_by_ad[ad_name] = ad_probe_idx + 1
                    probe_next_allowed_by_ad[ad_name] = now_mono + DIRECT_PROBE_AD_COOLDOWN_SECONDS
                    last_global_probe_ts = now_mono
                    inter_tier_delay = 0.0

                probe_desc = ", ".join(t.name for t in probe_tiers)
                log(
                    f"Intento #{attempts} en {ad_short}: sonda directa [{probe_desc}]...",
                    "INFO",
                )
                attempted_launch_this_cycle = True
                created, winner, last_oohc = attempt_cascade_launch(
                    compute_client=compute_client,
                    compartment_id=compartment_id,
                    ad_name=ad_name,
                    ad_short=ad_short,
                    image_id=image_id,
                    subnet_id=subnet_id,
                    ssh_pub_key=ssh_pub_key,
                    candidates=probe_tiers,
                    attempts=attempts,
                    inter_tier_delay_seconds=inter_tier_delay,
                    deadline=deadline,
                )
            else:
                # Gate liviano de solo lectura por AD consultando todos los tiers en 1 llamada
                status_by_tier = check_ad_capacity_cascade(compute_client, compartment_id, ad_name, tiers)
                capacity_checked_ads.add(ad_name)
                ad_unsup = unsupported_tiers_by_ad.setdefault(ad_name, set())
                for t in tiers:
                    if status_by_tier.get(t.name) == "HARDWARE_NOT_SUPPORTED":
                        ad_unsup.add(t.name)
                    elif t.name in ad_unsup and status_by_tier.get(t.name) == "AVAILABLE":
                        ad_unsup.discard(t.name)

                candidates, all_unsupported = select_launch_candidates(status_by_tier, tiers)

                if all_unsupported:
                    log(
                        f"{ad_short} reporta HARDWARE_NOT_SUPPORTED para todos los tiers; se excluye de la rotación.",
                        "WARN",
                    )
                    active_ads = [a for a in active_ads if a != ad_name]
                    ad_index = current_pos
                    continue

                if not candidates:
                    rate_limit_wait = INITIAL_RATE_LIMIT_WAIT_SECONDS
                    recovery_streak += 1
                    current_base_wait, recovery_streak, recovered = maybe_recover_pace(
                        current_base_wait, recovery_streak
                    )
                    if recovered:
                        log(f"Ritmo recuperado gradualmente a ~{current_base_wait}s tras racha limpia.", "INFO")
                    wait_s = compute_sleep_seconds(current_base_wait)
                    tier_summary = ", ".join(f"{t.name}={status_by_tier[t.name]}" for t in tiers)
                    log(
                        f"Intento #{attempts} en {ad_short}: sin capacidad ({tier_summary}). Próximo intento en {wait_s}s (restan {rem_min} min).",
                        "WARN",
                    )
                    _maybe_publish_searching(
                        ad_short,
                        f"Sin capacidad disponible ({strategy})",
                        rem_min,
                    )
                    remaining_s = deadline - time.monotonic()
                    if remaining_s <= 0:
                        break
                    time.sleep(min(wait_s, remaining_s))
                    continue

                # Al menos un tier indicó AVAILABLE o UNKNOWN -> lanzar en orden de prioridad
                cand_summary = ", ".join(f"{t.name}={status_by_tier[t.name]}" for t in candidates)
                log(f"Intento #{attempts} en {ad_short}: candidatos [{cand_summary}]. Lanzando...", "OK")
                attempted_launch_this_cycle = True
                created, winner, last_oohc = attempt_cascade_launch(
                    compute_client=compute_client,
                    compartment_id=compartment_id,
                    ad_name=ad_name,
                    ad_short=ad_short,
                    image_id=image_id,
                    subnet_id=subnet_id,
                    ssh_pub_key=ssh_pub_key,
                    candidates=candidates,
                    attempts=attempts,
                    inter_tier_delay_seconds=0.0,
                    deadline=deadline,
                )

            if created is None:
                if last_oohc is not None:
                    raise last_oohc
                remaining_s = deadline - time.monotonic()
                if remaining_s <= 0:
                    break
                time.sleep(min(compute_sleep_seconds(current_base_wait), remaining_s))
                continue

            register_secret(created.id)
            winner_ad_short = short_ad_name(getattr(created, "availability_domain", None) or ad_name)
            if winner is None:
                existing_specs = _instance_specs(created)
                log(
                    f"Instancia {TARGET_SHAPE} ({existing_specs}) detectada activa en {winner_ad_short} "
                    f"tras LimitExceeded en intento #{attempts}. Finalizando limpio.",
                    "OK",
                )
                status_pub.publish(
                    state="FOUND",
                    run_attempts=attempts,
                    rate_limits_429=rate_limits_429,
                    last_ad=winner_ad_short,
                    last_result=f"VPS detectada activa en {winner_ad_short}",
                    pace_seconds=current_base_wait,
                    remaining_minutes=0,
                    window_hours=effective_hours,
                    specs=existing_specs,
                )
                send_webhook_notification(
                    f"Scroll: VPS Oracle Always Free detectada activa en {winner_ad_short} "
                    f"({existing_specs}) tras {attempts} intento(s). Consultá la IP pública en Oracle Cloud Console."
                )
                return 0

            winner_specs = format_specs_summary(tiers, winner=winner)
            log(
                f"VPS {TARGET_SHAPE} [{winner.name}] ({winner_specs}) "
                f"creada con éxito en {winner_ad_short} tras {attempts} intento(s). "
                "Revisá la IP pública de forma privada en Oracle Cloud Console (omitida en logs públicos por seguridad).",
                "OK",
            )
            status_pub.publish(
                state="FOUND",
                run_attempts=attempts,
                rate_limits_429=rate_limits_429,
                last_ad=winner_ad_short,
                last_result=f"VPS [{winner.name}] creada con éxito en {winner_ad_short} (consultá la IP en Oracle Cloud Console)",
                pace_seconds=current_base_wait,
                remaining_minutes=0,
                window_hours=effective_hours,
                specs=winner_specs,
            )
            send_webhook_notification(
                f"Scroll: VPS Oracle Always Free [{winner.name}] creada con éxito en {winner_ad_short} "
                f"({winner_specs}) tras {attempts} intento(s). Consultá la IP pública en Oracle Cloud Console."
            )
            return 0

        except oci.exceptions.ServiceError as exc:
            msg_raw = (exc.message or "").strip()
            code = (exc.code or "").strip()
            code_lower = code.lower()

            # 429 tiene prioridad estricta sobre cualquier otro clasificador
            if is_rate_limit_error(exc):
                rate_limits_429 += 1
                if is_direct_probe and strategy == "hybrid":
                    # Rate-limiter desacoplado: 429 en sonda directa solo enfría ese AD sin frenar CapacityReport
                    rl_now = time.monotonic()
                    probe_next_allowed_by_ad[ad_name] = rl_now + DIRECT_PROBE_429_COOLDOWN_SECONDS
                    last_global_probe_ts = rl_now
                    wait_s = compute_sleep_seconds(current_base_wait)
                    cooldown_min = int(DIRECT_PROBE_429_COOLDOWN_SECONDS // 60)
                    log(
                        f"Intento #{attempts} en {ad_short}: 429 en sonda directa; "
                        f"cooldown en {ad_short} por {cooldown_min} min "
                        f"(CapacityReport mantiene ~{current_base_wait}s). Próximo en {wait_s}s.",
                        "WARN",
                    )
                    _maybe_publish_searching(
                        ad_short,
                        f"429 en sonda directa {ad_short} (CapacityReport mantiene ~{current_base_wait}s)",
                        rem_min,
                        force=(rate_limits_429 == 1),
                    )
                    remaining_s = deadline - time.monotonic()
                    if remaining_s <= 0:
                        break
                    time.sleep(min(wait_s, remaining_s))
                else:
                    recovery_streak = 0
                    if attempted_launch_this_cycle:
                        rl_now = time.monotonic()
                        probe_next_allowed_by_ad[ad_name] = rl_now + DIRECT_PROBE_429_COOLDOWN_SECONDS
                        last_global_probe_ts = rl_now
                    current_base_wait, pause_s, rate_limit_wait = apply_rate_limit_backoff(
                        current_base_wait, rate_limit_wait
                    )
                    log(
                        f"Intento #{attempts} en {ad_short}: 429 TooManyRequests. Pausa de {pause_s}s y ritmo ajustado a ~{current_base_wait}s.",
                        "WARN",
                    )
                    # Forzar solo en el primer 429 del ciclo para cuidar el cupo diario de KV
                    _maybe_publish_searching(
                        ad_short,
                        f"429 TooManyRequests (ritmo ajustado a ~{current_base_wait}s)",
                        rem_min,
                        force=(rate_limits_429 == 1),
                    )
                    remaining_s = deadline - time.monotonic()
                    if remaining_s <= 0:
                        break
                    time.sleep(min(pause_s, remaining_s))

            elif is_capacity_error(exc):
                if not (is_direct_probe and strategy == "hybrid"):
                    rate_limit_wait = INITIAL_RATE_LIMIT_WAIT_SECONDS
                    recovery_streak += 1
                    current_base_wait, recovery_streak, recovered = maybe_recover_pace(
                        current_base_wait, recovery_streak
                    )
                    if recovered:
                        log(f"Ritmo recuperado gradualmente a ~{current_base_wait}s tras racha limpia.", "INFO")
                wait_s = compute_sleep_seconds(current_base_wait)
                origin_tag = "sonda directa" if is_direct_probe else "al lanzar"
                log(
                    f"Intento #{attempts} en {ad_short}: sin capacidad [{origin_tag}] (Out of host capacity). Próximo en {wait_s}s (restan {rem_min} min).",
                    "WARN",
                )
                _maybe_publish_searching(
                    ad_short,
                    f"Sin capacidad disponible ({origin_tag})",
                    rem_min,
                )
                remaining_s = deadline - time.monotonic()
                if remaining_s <= 0:
                    break
                time.sleep(min(wait_s, remaining_s))

            elif is_limit_error(exc):
                try:
                    existing_now = find_existing_arm_instance(compute_client, compartment_id)
                except Exception as lookup_exc:
                    wait_s = max(30, current_base_wait + 15)
                    log(
                        f"Error transitorio verificando instancias tras {code} ({type(lookup_exc).__name__}). Reintentando en {wait_s}s.",
                        "WARN",
                    )
                    _maybe_publish_searching(
                        ad_short,
                        f"Verificando cuota tras error transitorio ({code})",
                        rem_min,
                    )
                    remaining_s = deadline - time.monotonic()
                    if remaining_s <= 0:
                        break
                    time.sleep(min(wait_s, remaining_s))
                    continue

                if existing_now is not None:
                    found_ad = short_ad_name(existing_now.availability_domain or ad_short)
                    found_specs = _instance_specs(existing_now)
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
                        specs=found_specs,
                    )
                    send_webhook_notification(
                        f"Scroll: VPS Oracle Always Free detectada activa en {found_ad} ({found_specs}) "
                        f"tras {attempts} intento(s). Consultá la IP pública en Oracle Cloud Console."
                    )
                    return 0

                if is_direct_probe and eligible_for_ad and eligible_for_ad[-1] not in probe_tiers:
                    wait_s = compute_sleep_seconds(current_base_wait)
                    cooldown_min = int(DIRECT_PROBE_AD_COOLDOWN_SECONDS // 60)
                    log(
                        f"Intento #{attempts} en {ad_short}: {code} en sonda parcial ({msg_raw}); "
                        f"continuando ({ad_short} probará el siguiente tier tras cooldown de {cooldown_min} min; próximo intento en {wait_s}s).",
                        "WARN",
                    )
                    _maybe_publish_searching(
                        ad_short,
                        f"Límite en sonda parcial ({code}), probando tier menor",
                        rem_min,
                    )
                    remaining_s = deadline - time.monotonic()
                    if remaining_s <= 0:
                        break
                    time.sleep(min(wait_s, remaining_s))
                    continue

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
                    specs=specs_summary,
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
                    specs=specs_summary,
                )
                return 1

            else:
                if attempted_launch_this_cycle and exc.status in (500, 502, 503, 504):
                    if _confirm_existing_after_error(ad_short, f"HTTP {exc.status}"):
                        return 0
                wait_s = max(30, current_base_wait + 15)
                log(
                    f"Respuesta inesperada en {ad_short} ({exc.status} {code}): {msg_raw}. Reintentando en {wait_s}s.",
                    "WARN",
                )
                _maybe_publish_searching(
                    ad_short,
                    f"Respuesta inesperada ({exc.status} {code})",
                    rem_min,
                )
                remaining_s = deadline - time.monotonic()
                if remaining_s <= 0:
                    break
                time.sleep(min(wait_s, remaining_s))

        except Exception as exc:
            if attempted_launch_this_cycle:
                if _confirm_existing_after_error(ad_short, f"error transitorio ({type(exc).__name__})"):
                    return 0

            log(f"Error transitorio de red: {type(exc).__name__}. Reintentando en 60s.", "WARN")
            _maybe_publish_searching(
                ad_short,
                f"Error transitorio de red ({type(exc).__name__})",
                rem_min,
            )
            remaining_s = deadline - time.monotonic()
            if remaining_s <= 0:
                break
            time.sleep(min(60, remaining_s))

    if not active_ads:
        log(
            f"Todos los ADs reportaron HARDWARE_NOT_SUPPORTED para los tiers solicitados ({specs_summary}).",
            "ERR",
        )
        status_pub.publish(
            state="ERROR",
            run_attempts=attempts,
            rate_limits_429=rate_limits_429,
            last_ad=last_ad_short,
            last_result="Todos los ADs reportan HARDWARE_NOT_SUPPORTED",
            pace_seconds=current_base_wait,
            remaining_minutes=0,
            window_hours=effective_hours,
            specs=specs_summary,
        )
        return 1

    status_pub.publish(
        state="WAITING_NEXT_CYCLE",
        run_attempts=attempts,
        rate_limits_429=rate_limits_429,
        last_ad=last_ad_short,
        last_result=f"Ciclo completado ({attempts} intentos sin cupo). Próximo ciclo automático en breve.",
        pace_seconds=current_base_wait,
        remaining_minutes=0,
        window_hours=effective_hours,
        specs=specs_summary,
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
        "--mode",
        choices=VALID_MODES,
        default=os.environ.get("SCROLL_MODE", "cascade").strip().lower() or "cascade",
        help="Estrategia de tiers: cascade (2c/12g -> 1c/6g -> 1c/4g), primary-only o fallback-only.",
    )
    parser.add_argument(
        "--strategy",
        choices=VALID_STRATEGIES,
        default=os.environ.get("SCROLL_STRATEGY", "hybrid").strip().lower() or "hybrid",
        help="Estrategia de sondeo: hybrid (CapacityReport + sonda directa), capacity-report o direct.",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Valida credenciales y recursos descubiertos sin lanzar instancia.",
    )
    args = parser.parse_args()

    try:
        return run(
            max_hours_override=args.max_hours,
            check_only=args.check_only,
            mode=args.mode,
            strategy=args.strategy,
        )
    except Exception as exc:
        log(f"Error fatal: {exc}", "ERR")
        return 1


if __name__ == "__main__":
    sys.exit(main())
