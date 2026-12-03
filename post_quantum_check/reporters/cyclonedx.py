from __future__ import annotations

import json
import uuid
from typing import Any

from post_quantum_check.models import AuditReport, CryptoAsset, redact_sensitive_text

_CDX_NAMESPACE = uuid.UUID("c4b7f8c2-9d6a-4f38-88f1-9c7e4e21a001")

_ASSET_TYPE_MAP: dict[str, str] = {
    "algorithm": "algorithm",
    "protocol": "protocol",
    "tls-endpoint": "protocol",
    "ssh-endpoint": "protocol",
    "ssh-key": "related-crypto-material",
    "ssh-config": "protocol",
    "runtime": "related-crypto-material",
    "library": "related-crypto-material",
}


def _map_primitive(primitive: str) -> str:
    lowered = primitive.lower()
    if "kem" in lowered or "kex" in lowered or "key-exchange" in lowered:
        return "kem"
    if "sig" in lowered or "key" in lowered:
        return "signature"
    if "hash" in lowered:
        return "hash"
    if "sym" in lowered or "aead" in lowered or "aes" in lowered:
        return "ae"
    if "tls" in lowered or "ssh" in lowered:
        return "other"
    return "other"


def _asset_to_component(asset: CryptoAsset, index: int) -> dict[str, Any]:
    cdx_asset_type = _ASSET_TYPE_MAP.get(asset.asset_type, "algorithm")
    safe_name = redact_sensitive_text(asset.name)
    safe_location = redact_sensitive_text(asset.location)
    bom_ref = f"crypto-asset-{index}-{uuid.uuid5(_CDX_NAMESPACE, f'{safe_name}:{safe_location}:{index}')}"

    crypto_props: dict[str, Any] = {
        "assetType": cdx_asset_type,
    }
    if cdx_asset_type == "algorithm":
        crypto_props["algorithmProperties"] = {
            "primitive": _map_primitive(asset.primitive),
        }
    elif cdx_asset_type == "protocol":
        crypto_props["protocolProperties"] = {
            "type": "tls" if "tls" in asset.asset_type else "other",
        }
    elif cdx_asset_type == "related-crypto-material":
        crypto_props["relatedCryptoMaterialProperties"] = {
            "type": "public-key" if asset.asset_type == "ssh-key" else "other",
        }

    properties: list[dict[str, str]] = [
        {"name": "post-quantum-check:asset-type", "value": asset.asset_type},
        {"name": "post-quantum-check:primitive", "value": asset.primitive},
        {"name": "post-quantum-check:location", "value": safe_location},
        {
            "name": "post-quantum-check:quantum-safe",
            "value": "true" if asset.quantum_safe else "false",
        },
        {
            "name": "post-quantum-check:hybrid",
            "value": "true" if asset.hybrid else "false",
        },
    ]
    if asset.recommended_replacement:
        properties.append(
            {
                "name": "post-quantum-check:recommended-replacement",
                "value": redact_sensitive_text(asset.recommended_replacement),
            }
        )

    return {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": safe_name,
        "cryptoProperties": crypto_props,
        "properties": properties,
    }


def render_cyclonedx(report: AuditReport) -> str:
    """Render a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON document."""
    fingerprint = "|".join(
        [
            report.tool_version,
            report.profile.value,
            report.generated_at,
            str(len(report.assets)),
            str(len(report.findings)),
        ]
    )
    serial = f"urn:uuid:{uuid.uuid5(_CDX_NAMESPACE, fingerprint)}"
    summary = report.summary()

    bom: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": report.generated_at,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "post-quantum-check",
                        "version": report.tool_version,
                    }
                ]
            },
            "properties": [
                {"name": "post-quantum-check:profile", "value": report.profile.value},
                {
                    "name": "post-quantum-check:readiness-score",
                    "value": str(summary["readiness_score"]),
                },
            ],
        },
        "components": [
            _asset_to_component(asset, idx)
            for idx, asset in enumerate(report.assets, start=1)
        ],
    }
    return json.dumps(bom, indent=2)
