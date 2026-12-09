"""Administrative commands for the DNS proxy local store."""
import argparse
import json
from pathlib import Path
from .config import DNSProxyConfig
from .runtime import build_policy_stack
from .storage import SQLiteStore


def main() -> None:
    parser = argparse.ArgumentParser(prog="openguard-dns")
    parser.add_argument("command", choices=["clear-cache", "pending-events", "apply-policy", "import-seed", "queue-stats", "purge"])
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--policy-file", default=None, help="JSON file used by apply-policy")
    parser.add_argument("--version", default="manual", help="Policy version label")
    args = parser.parse_args()
    if args.command == "apply-policy" and not args.policy_file:
        parser.error("apply-policy requires --policy-file")

    config = DNSProxyConfig(data_dir=args.data_dir) if args.data_dir else DNSProxyConfig()
    store = SQLiteStore(config.database_path, enforce_windows_acl=config.enforce_windows_acl)
    try:
        if args.command == "clear-cache":
            print(f"Deleted {store.clear_cache()} DNS cache entries.")
        elif args.command == "pending-events":
            for event in store.pending_events():
                print(event)
        elif args.command == "queue-stats":
            print(json.dumps(store.queue_stats(), indent=2))
        elif args.command == "purge":
            print(json.dumps(store.purge_expired_records(), indent=2))
        elif args.command == "import-seed":
            from .seed_data import DEFAULT_SEED, load_seed
            count = load_seed(args.policy_file or DEFAULT_SEED, store, args.version)
            print(f"Imported {count} seed domains into policy version {args.version}.")
        else:
            payload = json.loads(Path(args.policy_file).read_text(encoding="utf-8"))
            _, manager = build_policy_stack(config, store)
            manager.update(payload, args.version)
            print(f"Applied policy version {args.version}.")
    finally:
        store.close()


if __name__ == "__main__":
    main()
