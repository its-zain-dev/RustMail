import runpy
from pathlib import Path
import unittest

prepare = runpy.run_path(str(Path(__file__).with_name("prepare-push.py")))["prepare"]


def fixture():
    return {"project_info": {"project_id": "mail-app", "project_number": "1234567890"}, "client": [{
        "client_info": {"android_client_info": {"package_name": "dev.rustmail"},
                        "mobilesdk_app_id": "1:1234567890:android:123456789abcdef0"},
        "api_key": [{"current_key": "AIza" + "x" * 35}],
        "oauth_client": [{"client_type": 3, "client_id": "1234567890-example.apps.googleusercontent.com"}]
    }]}


class PushFiles(unittest.TestCase):
    def test_separate_env(self):
        client, server = prepare(fixture(), "https://relay.example.org")
        self.assertEqual(len(client), 7)
        self.assertEqual(client["WATCH_TOPIC"], "projects/mail-app/topics/rustmail-watch")
        self.assertEqual(server["PUSH_AUDIENCE"], client["RELAY_URL"] + "/push")
        self.assertNotIn("RELAY_EMAIL_KEY", client)
        self.assertNotIn("GOOGLE_APPLICATION_CREDENTIALS", client)
        self.assertEqual(len(server["RELAY_EMAIL_KEY"]), 64)
        self.assertNotEqual(server["RELAY_EMAIL_KEY"], prepare(fixture(), client["RELAY_URL"])[1]["RELAY_EMAIL_KEY"])

    def test_reject_unsafe_config(self):
        for relay in ["http://relay.example.org", "https://user@relay.example.org", "https://host/path"]:
            self.assertRaises(ValueError, prepare, fixture(), relay)
        self.assertRaises(ValueError, prepare, fixture(), "https://relay.example.org",
                          "9999999999-example.apps.googleusercontent.com")
        data = fixture()
        data["client"][0]["client_info"]["android_client_info"]["package_name"] = "other.app"
        self.assertRaises(ValueError, prepare, data, "https://relay.example.org")


if __name__ == "__main__":
    unittest.main()
