"""Database integration checks for lineage, flows and time boundaries."""

import getpass
from pathlib import Path
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from test_association_lineage import process
from test_association_network import flow_alert

from spine.manager_database import connect_manager_database
from spine.manager_routing import process_record_work
from spine.manager_views import load_annotation_context
from spine.manager_work import discover_work
from spine.storage import store_record

from check_manager_restart import counts, expect, revision


def run_checks(connection):
    baseline = counts(connection)
    baseline_revision = revision(connection)
    token = uuid.uuid4().hex
    context = load_annotation_context()
    originals = []

    def process_record(name, guid, parent=None, group="lineage", when=None):
        record = process(
            f"{token}-{name}",
            guid,
            parent,
            host=f"manager-{token}-{group}",
        )
        if when is not None:
            record["event_time"] = {"utc": when}
        return record

    def network_record(name, group="network", when=None, collector="suricata_eve"):
        record = flow_alert(
            f"{token}-{name}",
            scope=f"step4-rules/{token}/{group}",
            collector=collector,
        )
        if when is not None:
            record["event_time"] = {"utc": when}
        return record

    def route(record):
        originals.append(record)
        store_record(connection, record)
        discover_work(
            connection,
            source_scope=record["provenance"]["source_scope"],
        )
        work_id = connection.execute(
            """
            SELECT work_id
            FROM investigation.work_items
            WHERE work_kind = 'record'
              AND record_id = %s
              AND payload_sha256 = %s
            """,
            (record["record_id"], record["raw"]["sha256"]),
        ).fetchone()[0]

        result = process_record_work(
            connection, work_id, context=context
        )
        decision_id, decision = connection.execute(
            """
            SELECT decision_event_id, decision_document
            FROM investigation.routing_decisions
            WHERE work_id = %s
            """,
            (work_id,),
        ).fetchone()

        return result["case_id"], decision, decision_id

    with connection.transaction(force_rollback=True):
        parent_guid = str(uuid.uuid4())
        child_guid = str(uuid.uuid4())

        parent_case, _, _ = route(
            process_record("parent", parent_guid)
        )
        child_case, child_decision, _ = route(
            process_record("child", child_guid, parent_guid)
        )
        expect("direct child joins parent case", child_case, parent_case)

        rules = [
            rule["rule"]
            for case in child_decision["comparisons"]
            if case["case_id"] == parent_case
            for pair in case["alert_comparisons"]
            for rule in pair["relationship_rules"]
        ]
        expect(
            "persisted decision explains the lineage rule",
            "direct_parent_child_process" in rules,
            True,
        )

        different_host_case, _, _ = route(
            process_record(
                "other-host",
                child_guid,
                parent_guid,
                group="different-host",
            )
        )
        expect(
            "same GUIDs on another host remain separate",
            different_host_case != parent_case,
            True,
        )

        # Earlier event time, delivered after its child.
        late_parent_guid = str(uuid.uuid4())
        earlier_child_case, _, _ = route(
            process_record(
                "early-child-delivery",
                str(uuid.uuid4()),
                late_parent_guid,
                group="late-parent",
                when="2026-10-06T10:05:00Z",
            )
        )
        late_parent_case, _, _ = route(
            process_record(
                "late-parent-delivery",
                late_parent_guid,
                group="late-parent",
                when="2026-10-06T10:00:00Z",
            )
        )
        expect(
            "earlier-event parent delivered later joins child case",
            late_parent_case,
            earlier_child_case,
        )

        # Siblings alone do not establish a direct edge.
        ambiguous_parent = str(uuid.uuid4())
        sibling_one_case, _, _ = route(
            process_record(
                "sibling-one",
                str(uuid.uuid4()),
                ambiguous_parent,
                group="ambiguity",
            )
        )
        sibling_two_case, _, _ = route(
            process_record(
                "sibling-two",
                str(uuid.uuid4()),
                ambiguous_parent,
                group="ambiguity",
            )
        )
        expect(
            "siblings initially receive separate cases",
            sibling_one_case != sibling_two_case,
            True,
        )

        ambiguous_case, ambiguous_decision, ambiguous_event = route(
            process_record(
                "ambiguous-parent",
                ambiguous_parent,
                group="ambiguity",
            )
        )
        expect(
            "parent matching two cases receives a new case",
            ambiguous_case not in (sibling_one_case, sibling_two_case),
            True,
        )
        expect(
            "ambiguity reason retained",
            ambiguous_decision["reason"],
            "multiple_plausible_cases",
        )
        expect(
            "both eligible candidates retained",
            set(ambiguous_decision["candidate_case_ids"]),
            {sibling_one_case, sibling_two_case},
        )
        expect(
            "both ambiguous relationships persisted",
            {
                str(row[0])
                for row in connection.execute(
                    """
                    SELECT related_case_id
                    FROM investigation.case_relationships
                    WHERE decision_event_id = %s
                      AND relationship_kind = 'ambiguous_candidate'
                    """,
                    (ambiguous_event,),
                ).fetchall()
            },
            {sibling_one_case, sibling_two_case},
        )

        network_case, _, _ = route(network_record("flow-one"))
        matching_case, matching_decision, _ = route(
            network_record(
                "flow-two",
                when="2026-10-07T10:00:12Z",
            )
        )
        expect("matching ICMP flow joins case", matching_case, network_case)
        expect(
            "flow association is not duplicate identity",
            matching_decision["delivery"],
            "new",
        )
        expect(
            "flow occurrence count remains unsupported",
            matching_decision["occurrence"]["representation_matching_supported"],
            False,
        )

        different_flow = network_record("different-flow")
        different_flow["attributes"]["network"]["flow_id"] = "999"
        different_flow_case, _, _ = route(different_flow)
        expect(
            "different flow remains separate",
            different_flow_case != network_case,
            True,
        )

        other_scope_case, _, _ = route(
            network_record("other-scope", group="another-sensor")
        )
        expect(
            "identical flow ID across scopes remains separate",
            other_scope_case != network_case,
            True,
        )

        other_collector_case, _, _ = route(
            network_record("other-collector", collector="wazuh_alerts")
        )
        expect(
            "identical flow ID across collectors remains separate",
            other_collector_case != network_case,
            True,
        )

        # Valid chaining reaches exactly the maximum case span.
        span_cases = []
        for name, when in (
            ("span-start", "2026-10-07T10:00:00Z"),
            ("span-middle", "2026-10-07T11:00:00Z"),
            ("span-boundary", "2026-10-07T12:00:00Z"),
        ):
            case_id, _, _ = route(
                network_record(name, group="span", when=when)
            )
            span_cases.append(case_id)

        expect(
            "one-hour gaps and exact two-hour span are accepted",
            len(set(span_cases)),
            1,
        )

        beyond_case, beyond_decision, _ = route(
            network_record(
                "span-exceeded",
                group="span",
                when="2026-10-07T12:00:01Z",
            )
        )
        expect(
            "two-hour span plus one second creates another case",
            beyond_case != span_cases[0],
            True,
        )
        comparison = next(
            item for item in beyond_decision["comparisons"]
            if item["case_id"] == span_cases[0]
        )
        expect(
            "persisted comparison records exceeded span",
            comparison["case_span_seconds"],
            7201.0,
        )
        expect(
            "exceeded-span case is ineligible",
            comparison["eligible"],
            False,
        )

        gap_case, _, _ = route(
            network_record("gap-start", group="gap")
        )
        distant_case, _, _ = route(
            network_record(
                "gap-exceeded",
                group="gap",
                when="2026-10-07T11:00:01Z",
            )
        )
        expect(
            "pairwise gap plus one second prevents joining",
            distant_case != gap_case,
            True,
        )

        missing_time = network_record("missing-time", group="missing-time")
        missing_time["event_time"] = None
        _, missing_decision, _ = route(missing_time)
        expect(
            "missing event time still routes conservatively",
            missing_decision["decision"],
            "NEW_CASE",
        )

        for record in originals:
            expect(
                "stored original unchanged",
                connection.execute(
                    """
                    SELECT document FROM ingestion.records
                    WHERE record_id = %s
                    """,
                    (record["record_id"],),
                ).fetchone()[0],
                record,
            )

    expect("all temporary rows rolled back", counts(connection), baseline)
    expect(
        "global routing revision restored",
        revision(connection),
        baseline_revision,
    )


def main():
    password = getpass.getpass("spine_app password: ")
    with connect_manager_database(
        dbname="spine_step4_dev",
        password=password,
    ) as connection:
        expect(
            "connected to development database",
            connection.execute(
                "SELECT current_database()"
            ).fetchone()[0],
            "spine_step4_dev",
        )
        run_checks(connection)

    print("SUCCESS: manager association-rule integration checks passed")
    print("All temporary fixtures rolled back.")
    print("These checks verify policy integration, not incident accuracy.")


if __name__ == "__main__":
    main()