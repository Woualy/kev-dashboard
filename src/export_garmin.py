from __future__ import annotations

import base64
import io
import json
import os
import re
import sys
import zipfile
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import fitdecode
from garmin_personal_api import GarminPersonalApiClient, PersonalApiAuthenticator

PAGE_SIZE = 100


def parse_french_date(value: str, label: str) -> date:
    """Accept only the requested French format DD/MM/YYYY."""
    try:
        return datetime.strptime(value.strip(), "%d/%m/%Y").date()
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} doit être au format JJ/MM/AAAA (ex. 04/01/2027).") from exc


def json_safe(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, bytes):
        return {"encoding": "base64", "value": base64.b64encode(value).decode("ascii")}
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, (list, tuple)):
        return [json_safe(item) for item in value]
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    return str(value)


def json_write(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def extract_records(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("activities", "activityList", "items", "data", "results"):
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
    return []


def activity_id(record: dict[str, Any]) -> str | None:
    for key in ("activityId", "activity_id", "id"):
        value = record.get(key)
        if value is not None and str(value).isdigit():
            return str(value)
    return None


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value)


def extract_fit_files(archive_bytes: bytes, activity_id_value: str, output_dir: Path) -> list[Path]:
    """Extract .fit members from Garmin's ZIP archive without trusting member paths."""
    extracted: list[Path] = []
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
        for member in archive.infolist():
            if member.is_dir() or not member.filename.lower().endswith(".fit"):
                continue
            basename = Path(member.filename).name
            target = output_dir / f"{safe_name(activity_id_value)}_{safe_name(basename)}"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.read(member))
            extracted.append(target)
    return extracted


def decode_fit(path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Decode every FIT data message and derive a compact activity summary."""
    messages: list[dict[str, Any]] = []
    with fitdecode.FitReader(path) as fit:
        for frame in fit:
            if frame.frame_type != fitdecode.FIT_FRAME_DATA:
                continue
            fields = []
            for field in frame.fields:
                fields.append({
                    "name": field.name,
                    "value": json_safe(field.value),
                    "units": getattr(field, "units", None),
                })
            messages.append({"message": frame.name, "fields": fields})

    records = [m for m in messages if m["message"] == "record"]
    sessions = [m for m in messages if m["message"] == "session"]
    laps = [m for m in messages if m["message"] == "lap"]
    file_ids = [m for m in messages if m["message"] == "file_id"]

    def values(message: dict[str, Any]) -> dict[str, Any]:
        return {f["name"]: f["value"] for f in message["fields"]}

    record_values = [values(m) for m in records]
    session_values = [values(m) for m in sessions]
    first_session = session_values[0] if session_values else {}

    def numeric(items: list[dict[str, Any]], key: str) -> list[float]:
        result = []
        for item in items:
            value = item.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                result.append(float(value))
        return result

    def mean(items: list[dict[str, Any]], key: str) -> float | None:
        vals = numeric(items, key)
        return round(sum(vals) / len(vals), 2) if vals else None

    def maximum(items: list[dict[str, Any]], key: str) -> float | None:
        vals = numeric(items, key)
        return round(max(vals), 2) if vals else None

    timestamps = [v.get("timestamp") for v in record_values if isinstance(v.get("timestamp"), str)]
    summary = {
        "fit_file": path.name,
        "message_counts": {
            "total": len(messages), "record": len(records), "lap": len(laps),
            "session": len(sessions), "file_id": len(file_ids),
        },
        "sport": first_session.get("sport"),
        "sub_sport": first_session.get("sub_sport"),
        "start_time": json_safe(first_session.get("start_time") or (timestamps[0] if timestamps else None)),
        "timestamp_first_record": timestamps[0] if timestamps else None,
        "timestamp_last_record": timestamps[-1] if timestamps else None,
        "total_elapsed_time_s": first_session.get("total_elapsed_time"),
        "total_timer_time_s": first_session.get("total_timer_time"),
        "total_distance_m": first_session.get("total_distance"),
        "total_ascent_m": first_session.get("total_ascent"),
        "total_descent_m": first_session.get("total_descent"),
        "avg_heart_rate_bpm": first_session.get("avg_heart_rate", mean(record_values, "heart_rate")),
        "max_heart_rate_bpm": first_session.get("max_heart_rate", maximum(record_values, "heart_rate")),
        "avg_power_w": first_session.get("avg_power", mean(record_values, "power")),
        "max_power_w": first_session.get("max_power", maximum(record_values, "power")),
        "avg_speed_m_s": first_session.get("avg_speed", mean(record_values, "speed")),
        "max_speed_m_s": first_session.get("max_speed", maximum(record_values, "speed")),
        "avg_cadence_rpm": first_session.get("avg_cadence", mean(record_values, "cadence")),
        "calories_kcal": first_session.get("total_calories"),
    }
    return {"source_fit_file": path.name, "messages": messages}, summary


def main() -> int:
    api_key = os.environ.get("GARMIN_PERSONAL_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("Le secret GARMIN_PERSONAL_API_KEY est absent.")

    start_date = parse_french_date(os.environ.get("GARMIN_START_DATE", ""), "La date de début")
    end_date = parse_french_date(os.environ.get("GARMIN_END_DATE", ""), "La date de fin")
    if end_date < start_date:
        raise ValueError("La date de fin doit être égale ou postérieure à la date de début.")

    include_fit = os.environ.get("GARMIN_INCLUDE_FIT", "false").lower() == "true"
    output_dir = Path(os.environ.get("GARMIN_OUTPUT_DIR", "garmin-export"))
    output_dir.mkdir(parents=True, exist_ok=True)

    print(f"Période demandée : {start_date.strftime('%d/%m/%Y')} → {end_date.strftime('%d/%m/%Y')}")
    print("Conversion interne des dates au format ISO pour l'API Garmin.")
    print("Authentification auprès de Garmin…")
    with PersonalApiAuthenticator() as authenticator:
        token = authenticator.obtain_token(api_key)

    all_pages: list[Any] = []
    all_records: list[dict[str, Any]] = []
    offset = 0
    details_exported = 0
    fit_archives_exported = 0
    fit_files_extracted = 0
    fit_files_decoded = 0
    fit_errors: list[dict[str, str]] = []
    fit_summaries: list[dict[str, Any]] = []

    with GarminPersonalApiClient(token.access_token) as client:
        while True:
            page = client.search_activities(start=offset, limit=PAGE_SIZE,
                start_date=start_date.isoformat(), end_date=end_date.isoformat())
            all_pages.append(page)
            records = extract_records(page)
            all_records.extend(records)
            print(f"Page {offset // PAGE_SIZE + 1} : {len(records)} activité(s) reconnue(s).")
            if len(records) < PAGE_SIZE:
                break
            offset += PAGE_SIZE

        json_write(output_dir / "activities.json", all_records)
        json_write(output_dir / "activities_pages_raw.json", all_pages)

        ids = sorted({activity_id(item) for item in all_records if activity_id(item)})
        for index, item_id in enumerate(ids, start=1):
            try:
                detail = client.get_activity(int(item_id))
                json_write(output_dir / "activity_details" / f"{item_id}.json", detail)
                details_exported += 1
                print(f"Détail {index}/{len(ids)} exporté (activité {item_id}).")
            except Exception as exc:
                print(f"AVERTISSEMENT : détail {item_id} non récupéré ({type(exc).__name__}).")

            if include_fit:
                try:
                    archive_bytes = client.download_activity(int(item_id))
                    fit_archives_exported += 1
                    archive_path = output_dir / "fit_archives" / f"{item_id}.zip"
                    archive_path.parent.mkdir(parents=True, exist_ok=True)
                    archive_path.write_bytes(archive_bytes)
                    extracted = extract_fit_files(archive_bytes, item_id, output_dir / "fit_files")
                    fit_files_extracted += len(extracted)
                    for fit_path in extracted:
                        try:
                            decoded, summary = decode_fit(fit_path)
                            json_write(output_dir / "fit_decoded" / f"{fit_path.stem}.json", decoded)
                            summary["activity_id"] = item_id
                            fit_summaries.append(summary)
                            fit_files_decoded += 1
                        except Exception as exc:
                            fit_errors.append({"file": fit_path.name, "error": type(exc).__name__})
                            print(f"AVERTISSEMENT : décodage FIT impossible pour {fit_path.name} ({type(exc).__name__}).")
                except Exception as exc:
                    print(f"AVERTISSEMENT : FIT {item_id} non téléchargé ({type(exc).__name__}).")

    json_write(output_dir / "fit_activity_summary.json", fit_summaries)
    manifest = {
        "exported_at_utc": datetime.now(timezone.utc).isoformat(),
        "date_format_input": "DD/MM/YYYY",
        "period_display": {"start": start_date.strftime("%d/%m/%Y"), "end": end_date.strftime("%d/%m/%Y")},
        "period_api": {"start": start_date.isoformat(), "end": end_date.isoformat()},
        "activity_records_detected": len(all_records),
        "activity_ids_detected": len(ids),
        "activity_details_exported": details_exported,
        "fit_download_requested": include_fit,
        "fit_archives_exported": fit_archives_exported,
        "fit_files_extracted": fit_files_extracted,
        "fit_files_decoded": fit_files_decoded,
        "fit_decode_errors": fit_errors,
        "pages": len(all_pages),
    }
    json_write(output_dir / "manifest.json", manifest)
    print(f"Export terminé : {len(all_records)} activité(s), {fit_files_decoded} fichier(s) FIT décodé(s).")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"ÉCHEC : {type(error).__name__}: {error}", file=sys.stderr)
        raise SystemExit(1)
