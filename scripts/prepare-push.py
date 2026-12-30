#!/usr/bin/env python3
"""Generate public Android and private relay configuration offline. No cloud changes."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets


def checked(value, pattern, name):
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError(f"Check {name} in the Firebase project for dev.rustmail")
    return value


def prepare(services, relay, web_client=None):
    info = services["project_info"]
    project = checked(info["project_id"], r"[a-z][a-z0-9-]{4,28}[a-z0-9]", "project ID")
    number = checked(info["project_number"], r"[0-9]{5,20}", "sender number")
    clients = [c for c in services["client"] if
               c["client_info"].get("android_client_info", {}).get("package_name") == "dev.rustmail"]
    if len(clients) != 1:
        raise ValueError("Expected exactly one Android client for dev.rustmail")
    client = clients[0]
    if not web_client:
        ids = {x["client_id"] for x in client.get("oauth_client", []) if x["client_type"] == 3}
        if len(ids) != 1:
            raise ValueError("Specify --web-client with the Web OAuth client ID (not a secret)")
        web_client = ids.pop()
    checked(web_client, rf"{number}-[a-z0-9]+[.]apps[.]googleusercontent[.]com", "Web client")
    relay = checked(relay.rstrip("/"), r"https://(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?[.])+[a-zA-Z]{2,63}",
                    "HTTPS relay origin")
    app = checked(client["client_info"]["mobilesdk_app_id"], rf"1:{number}:android:[a-f0-9]{{8,64}}", "app ID")
    api_key = checked(client["api_key"][0]["current_key"], r"AIza[A-Za-z0-9_-]{35}", "Android API key")
    mobile = dict(FIREBASE_PROJECT_ID=project, FIREBASE_SENDER_ID=number, FIREBASE_APP_ID=app,
                  FIREBASE_API_KEY=api_key, GOOGLE_WEB_CLIENT_ID=web_client, RELAY_URL=relay,
                  WATCH_TOPIC=f"projects/{project}/topics/rustmail-watch")
    server = dict(RELAY_BIND="127.0.0.1:3001", RELAY_DB="/var/lib/rustmail/relay.sqlite",
                  RELAY_EMAIL_KEY=secrets.token_hex(32), GOOGLE_WEB_CLIENT_ID=web_client,
                  PUSH_AUDIENCE=relay + "/push", PUSH_SERVICE_ACCOUNT=f"rustmail-push@{project}.iam.gserviceaccount.com",
                  PUSH_SUBSCRIPTION=f"projects/{project}/subscriptions/rustmail-delivery",
                  FIREBASE_PROJECT_ID=project, GOOGLE_APPLICATION_CREDENTIALS="/etc/rustmail/fcm-service-account.json")
    return mobile, server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("google_services", type=Path)
    parser.add_argument("--relay", required=True, help="https:// domain of your own relay")
    parser.add_argument("--web-client")
    parser.add_argument("--out", type=Path, default=Path("rustmail-push-config"))
    args = parser.parse_args()
    os.umask(0o077)
    try:
        mobile, server = prepare(json.loads(args.google_services.read_text()), args.relay, args.web_client)
        args.out.mkdir(mode=0o700, exist_ok=False)
        (args.out / "rustmail-push.json").write_text(json.dumps(mobile, indent=2) + "\n")
        (args.out / "relay.env").write_text("".join(f"{k}={v}\n" for k, v in server.items()))
    except FileExistsError:
        parser.error("Output already exists. Keep the existing relay key. Choose a new output directory.")
    except (IndexError, KeyError, TypeError, AttributeError, json.JSONDecodeError):
        parser.error("Expected a Firebase Android google-services.json file")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print("Created rustmail-push.json for Android and private relay.env for the server only. No services were activated.")


if __name__ == "__main__":
    main()
