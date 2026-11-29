"""Read preserved possible-gap history relevant to evidence source scopes."""

from copy import deepcopy

from spine.manager_views import require_transaction
from spine.storage import validate_record


GAP_CONTEXT_VERSION = "manager_gap_context/1"


def read_gap_context(connection, records):
    """Read possible-gap events for the supplied records' source scopes.

    Requires a caller-owned transaction and performs no writes.

    Scope matching provides contextual relevance only. Even an event
    from a directly linked collector generation does not prove that
    a particular alert was affected by missing evidence.

    No current-health, retirement or event-time filter removes history.
    """
    require_transaction(connection)

    if not isinstance(records, (list, tuple)) or not records:
        raise ValueError("Expected a nonempty collection of evidence records")

    record_ids = set()
    source_scopes = set()

    for record in records:
        validated = validate_record(record)
        record_ids.add(validated[0])
        source_scopes.add(validated[2])

    record_ids = sorted(record_ids)
    source_scopes = sorted(source_scopes)

    file_links = {}
    for generation_id, record_id in connection.execute(
        """
        SELECT DISTINCT generation_id, record_id
        FROM ingestion.file_outcomes
        WHERE record_id = ANY(%s)
        ORDER BY generation_id, record_id
        """,
        (record_ids,),
    ).fetchall():
        file_links.setdefault(str(generation_id), []).append(record_id)

    eventlog_links = {}
    for generation_id, record_id in connection.execute(
        """
        SELECT DISTINCT generation_id, record_id
        FROM ingestion.eventlog_outcomes
        WHERE record_id = ANY(%s)
        ORDER BY generation_id, record_id
        """,
        (record_ids,),
    ).fetchall():
        eventlog_links.setdefault(str(generation_id), []).append(record_id)

    file_events = []

    rows = connection.execute(
        """
        SELECT
            e.event_id,
            e.generation_id,
            g.input_format,
            g.source_scope,
            e.event_type,
            e.detected_at,
            e.checkpoint_offset,
            e.observed_size,
            e.possible_evidence_gap,
            e.details
        FROM ingestion.file_generation_events AS e
        JOIN ingestion.file_generations AS g
          ON g.generation_id = e.generation_id
        WHERE g.source_scope = ANY(%s)
          AND e.possible_evidence_gap IS TRUE
        ORDER BY e.detected_at, e.event_id
        """,
        (source_scopes,),
    ).fetchall()

    for row in rows:
        (
            event_id,
            generation_id,
            input_format,
            source_scope,
            event_type,
            detected_at,
            checkpoint_offset,
            observed_size,
            possible_gap,
            details,
        ) = row

        generation_text = str(generation_id)
        linked_records = file_links.get(generation_text, [])

        file_events.append({
            "event_id": str(event_id),
            "generation_id": generation_text,
            "input_format": input_format,
            "source_scope": source_scope,
            "event_type": event_type,
            "detected_at": detected_at.isoformat(),
            "checkpoint_offset": checkpoint_offset,
            "observed_size": observed_size,
            "possible_evidence_gap": possible_gap,
            "details": deepcopy(details),
            "linked_case_record_ids": list(linked_records),
            "relevance_basis": (
                "source_scope_and_record_generation"
                if linked_records
                else "source_scope_only"
            ),
            "specific_record_impact_established": False,
        })

    eventlog_events = []

    rows = connection.execute(
        """
        SELECT
            e.event_id,
            e.generation_id,
            g.source_scope,
            g.channel,
            g.computer,
            e.event_type,
            e.detected_at,
            e.possible_evidence_gap,
            e.details
        FROM ingestion.eventlog_generation_events AS e
        JOIN ingestion.eventlog_generations AS g
          ON g.generation_id = e.generation_id
        WHERE g.source_scope = ANY(%s)
          AND e.possible_evidence_gap IS TRUE
        ORDER BY e.detected_at, e.event_id
        """,
        (source_scopes,),
    ).fetchall()

    for row in rows:
        (
            event_id,
            generation_id,
            source_scope,
            channel,
            computer,
            event_type,
            detected_at,
            possible_gap,
            details,
        ) = row

        generation_text = str(generation_id)
        linked_records = eventlog_links.get(generation_text, [])

        eventlog_events.append({
            "event_id": str(event_id),
            "generation_id": generation_text,
            "source_scope": source_scope,
            "channel": channel,
            "computer": computer,
            "event_type": event_type,
            "detected_at": detected_at.isoformat(),
            "possible_evidence_gap": possible_gap,
            "details": deepcopy(details),
            "linked_case_record_ids": list(linked_records),
            "relevance_basis": (
                "source_scope_and_record_generation"
                if linked_records
                else "source_scope_only"
            ),
            "specific_record_impact_established": False,
        })

    return {
        "schema_version": GAP_CONTEXT_VERSION,
        "record_ids": record_ids,
        "source_scopes": source_scopes,
        "file_generation_events": file_events,
        "eventlog_generation_events": eventlog_events,
        "possible_gap_event_count": (
            len(file_events) + len(eventlog_events)
        ),
        "history_truncated": False,
        "current_health_used_to_clear_history": False,
        "telemetry_completeness_established": False,
        "limitations": [
            "Source-scope relevance does not prove a case-specific evidence gap.",
            "Generation linkage does not prove that an individual record was affected.",
            "No recorded possible-gap event does not establish complete telemetry.",
            "This lookup covers file-generation and event-log gap ledgers only.",
            "Events committed after these queries require a later lookup.",
        ],
    }