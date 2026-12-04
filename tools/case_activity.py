"""Read activity history or evaluate dormancy; analyst closure is separate."""
import argparse
from getpass import getpass
import json
from uuid import UUID
from spine.manager_database import connect_manager_database
from spine.manager_activity import read_activity, read_maintenance_check, evaluate_dormancy


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['status', 'evaluate'])
    parser.add_argument('case_id', type=UUID)
    parser.add_argument('--port', type=int, default=5432)
    parser.add_argument('--after-revision', type=int, default=0)
    args = parser.parse_args()
    with connect_manager_database(dbname='spine_step5_dev', port=args.port,
                                  password=getpass('spine_app password: ')) as connection:
        result = (read_activity(connection, args.case_id, after_revision=args.after_revision)
                  if args.action == 'status' else evaluate_dormancy(connection, args.case_id))
        if args.action == 'status':
            result['maintenance_check'] = read_maintenance_check(connection, args.case_id)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
