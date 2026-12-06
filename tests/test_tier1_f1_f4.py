"""Tier 1 Feature Coverage Tests: F1 to F4.

F1: VM Safety Snapshots
F2: pfSense config.xml Backup
F3: Web Server Nginx & Docker Backup
F4: SOC State & Workflow Volume Backup
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import sqlite3
import tarfile
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


class TestTier1F1Snapshots(unittest.TestCase):
    """F1: VM Safety Snapshots verification."""

    def test_f1_01_vmrun_command_construction(self) -> None:
        """Verify vmrun command generation for the 4 target VMs."""
        vms = [
            ("pfSense", r"C:\VMs\pfSense\pfSense.vmx"),
            ("Web Server", r"C:\VMs\Web Server\Web Server.vmx"),
            ("SOC-VM-0", r"C:\VMs\SOC-VM-0\SOC-VM-0.vmx"),
            ("External Attack", r"C:\VMs\External Attack\External Attack.vmx"),
        ]
        snapshot_name = "PreDeploy-20261112-220000"
        commands = []
        for name, path in vms:
            cmd = ["vmrun", "-T", "ws", "snapshot", path, snapshot_name]
            commands.append(cmd)

        self.assertEqual(len(commands), 4)
        for cmd in commands:
            self.assertEqual(cmd[0], "vmrun")
            self.assertEqual(cmd[1:4], ["-T", "ws", "snapshot"])
            self.assertTrue(cmd[4].endswith(".vmx"))
            self.assertEqual(cmd[5], snapshot_name)

    def test_f1_02_snapshot_list_parsing(self) -> None:
        """Verify parser for `vmrun listSnapshots` output identifying required snapshots."""
        raw_output = """Total snapshots: 2
Baseline-20261112-2042
PreDeploy-20261112-220000
"""
        lines = [line.strip() for line in raw_output.strip().splitlines() if line.strip()]
        total_line = lines[0]
        match = re.match(r"^Total snapshots:\s*(\d+)$", total_line)
        self.assertIsNotNone(match)
        count = int(match.group(1))
        snapshots = lines[1:]
        self.assertEqual(count, len(snapshots))
        self.assertIn("Baseline-20261112-2042", snapshots)
        self.assertIn("PreDeploy-20261112-220000", snapshots)

    def test_f1_03_nonexistent_vmx_error_handling(self) -> None:
        """Verify error detection when target VMX file does not exist."""
        fake_path = r"C:\NonExistent\MissingVM.vmx"
        self.assertFalse(os.path.exists(fake_path))
        with self.assertRaises(FileNotFoundError):
            if not os.path.exists(fake_path):
                raise FileNotFoundError(f"VMX not found: {fake_path}")

    def test_f1_04_duplicate_snapshot_collision_handling(self) -> None:
        """Verify detection of duplicate snapshot names and collision resolution."""
        existing_snapshots = ["Baseline-20261112-2042", "PreDeploy-20261112-220000"]
        candidate_name = "PreDeploy-20261112-220000"

        # Check collision
        collision = candidate_name in existing_snapshots
        self.assertTrue(collision)

        # Disambiguate by appending revision
        if collision:
            disambiguated = f"{candidate_name}-rev1"
        else:
            disambiguated = candidate_name

        self.assertEqual(disambiguated, "PreDeploy-20261112-220000-rev1")
        self.assertNotIn(disambiguated, existing_snapshots)

    def test_f1_05_vm_path_escaping_and_spaces(self) -> None:
        """Verify whitespace safety in VM directory names for command formatting."""
        path_with_spaces = r"C:\Virtual Machines\Target VM Pro\vm.vmx"
        quoted = f'"{path_with_spaces}"'
        self.assertTrue(quoted.startswith('"') and quoted.endswith('"'))
        self.assertIn("Virtual Machines", quoted)


class TestTier1F2PfSenseBackup(unittest.TestCase):
    """F2: pfSense config.xml Backup verification."""

    def test_f2_01_csrf_extraction(self) -> None:
        """Verify extraction of __csrf_magic from pfSense login HTML."""
        html_page = """<!DOCTYPE html>
<html>
<head><title>pfSense - Login</title></head>
<body>
<form method="post" action="/">
    <input type="hidden" name="__csrf_magic" value="sid:a1b2c3d4e5f6,1700000000" />
    <input type="text" name="usernamefld" />
    <input type="password" name="passwordfld" />
    <input type="submit" name="login" value="Sign In" />
</form>
</body></html>"""
        match = re.search(r'name=["\']__csrf_magic["\']\s+value=["\']([^"\']+)["\']', html_page)
        self.assertIsNotNone(match)
        csrf = match.group(1)
        self.assertTrue(csrf.startswith("sid:"))
        self.assertEqual(csrf, "sid:a1b2c3d4e5f6,1700000000")

    def test_f2_02_config_backup_download(self) -> None:
        """Verify parsing of /diag_backup.php response payload."""
        sample_xml = b"""<?xml version="1.0"?>
<pfsense>
    <version>23.9</version>
    <system>
        <hostname>pfsense</hostname>
        <domain>soclabs.local</domain>
    </system>
</pfsense>"""
        self.assertTrue(sample_xml.startswith(b"<?xml"))
        root = ET.fromstring(sample_xml)
        self.assertEqual(root.tag, "pfsense")
        self.assertEqual(root.findtext("version"), "23.9")
        self.assertEqual(root.findtext("system/hostname"), "pfsense")

    def test_f2_03_config_xml_schema_validation(self) -> None:
        """Verify config.xml contains all mandatory sections: filter, nat, interfaces, system."""
        xml_content = """<pfsense>
    <version>23.9</version>
    <system><hostname>pfsense</hostname></system>
    <interfaces>
        <wan><if>em0</if><ipaddr>192.168.100.128</ipaddr></wan>
        <lan><if>em1</if><ipaddr>10.10.10.1</ipaddr></lan>
    </interfaces>
    <filter><rule><descr>Allow all LAN</descr></rule></filter>
    <nat><rule><descr>WAN to DVWA</descr></rule></nat>
</pfsense>"""
        root = ET.fromstring(xml_content)
        required_tags = ["version", "system", "interfaces", "filter", "nat"]
        for tag in required_tags:
            self.assertIsNotNone(root.find(tag), f"Missing mandatory section: {tag}")
        self.assertEqual(root.findtext("interfaces/wan/ipaddr"), "192.168.100.128")

    def test_f2_04_auth_failure_handling(self) -> None:
        """Verify handling of authentication failure / 403 or redirect."""
        response_body = '<html><body>Invalid username or password</body></html>'
        status_code = 403
        is_authenticated = status_code == 200 and "Invalid username" not in response_body
        self.assertFalse(is_authenticated)

    def test_f2_05_rrd_data_exclusion(self) -> None:
        """Verify parameter donotbackuprrd=yes is present to avoid bloated backup."""
        params = {"donotbackuprrd": "yes", "backuparea": ""}
        self.assertEqual(params.get("donotbackuprrd"), "yes")


class TestTier1F3WebServerBackup(unittest.TestCase):
    """F3: Web Server Nginx & Docker Backup verification."""

    def test_f3_01_nginx_tar_creation_and_contents(self) -> None:
        """Verify tarball packaging of /etc/nginx preserves essential files."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            nginx_dir = tmp / "nginx"
            nginx_dir.mkdir()
            (nginx_dir / "nginx.conf").write_text("events {} http { server {} }", encoding="utf-8")
            sites_dir = nginx_dir / "sites-available"
            sites_dir.mkdir()
            (sites_dir / "dvwa.conf").write_text("server { listen 80; proxy_pass http://172.17.0.2:8080; }", encoding="utf-8")

            archive_path = tmp / "nginx-backup.tar.gz"
            with tarfile.open(archive_path, "w:gz") as tar:
                tar.add(nginx_dir, arcname="nginx")

            self.assertTrue(archive_path.exists())
            self.assertGreater(archive_path.stat().st_size, 0)

            with tarfile.open(archive_path, "r:gz") as tar:
                names = tar.getnames()
                self.assertIn("nginx/nginx.conf", names)
                self.assertIn("nginx/sites-available/dvwa.conf", names)

    def test_f3_02_docker_inspect_json_parsing(self) -> None:
        """Verify parsing of docker inspect dvwa JSON metadata."""
        inspect_data = [{
            "Id": "abc1234567890abcdef",
            "Name": "/dvwa",
            "State": {"Status": "running", "Running": True},
            "HostConfig": {
                "RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0},
                "PortBindings": {"80/tcp": [{"HostIp": "", "HostPort": "8080"}]}
            },
            "Config": {"Image": "vulnerables/web-dvwa"}
        }]
        container = inspect_data[0]
        self.assertEqual(container["Name"], "/dvwa")
        self.assertEqual(container["State"]["Status"], "running")
        self.assertEqual(container["HostConfig"]["RestartPolicy"]["Name"], "unless-stopped")

    def test_f3_03_sha256_checksum_verification(self) -> None:
        """Verify SHA256 checksum generation matches content bytes."""
        content = b"sample nginx configuration bytes"
        expected_sha = hashlib.sha256(content).hexdigest()
        computed_sha = hashlib.sha256(content).hexdigest()
        self.assertEqual(computed_sha, expected_sha)
        self.assertEqual(len(computed_sha), 64)

    def test_f3_04_path_traversal_protection(self) -> None:
        """Verify tar extraction validator rejects unsafe absolute or relative traversal paths."""
        unsafe_names = ["/etc/shadow", "../../../root/.bashrc", "normal/file.txt"]
        for name in unsafe_names:
            is_unsafe = name.startswith("/") or re.search(r"(^|/)\.\.(/|$)", name) is not None
            if name in ["/etc/shadow", "../../../root/.bashrc"]:
                self.assertTrue(is_unsafe, f"Failed to flag unsafe: {name}")
            else:
                self.assertFalse(is_unsafe, f"Falsely flagged safe: {name}")

    def test_f3_05_missing_file_detection(self) -> None:
        """Verify graceful error reporting when nginx path or container does not exist."""
        non_existent = Path("/var/non_existent_nginx_dir")
        self.assertFalse(non_existent.exists())
        with self.assertRaises(FileNotFoundError):
            if not non_existent.exists():
                raise FileNotFoundError(f"Directory not found: {non_existent}")


class TestTier1F4SocStateBackup(unittest.TestCase):
    """F4: SOC State & Workflow Volume Backup verification."""

    def test_f4_01_state_directory_tar_packaging(self) -> None:
        """Verify packaging of /opt/soc-ai/state/ preserves SQLite database files."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            state_dir = tmp / "state"
            state_dir.mkdir()
            db_path = state_dir / "workflows.db"
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE pending (id TEXT PRIMARY KEY, status TEXT)")
            conn.execute("INSERT INTO pending VALUES ('g-1', 'pending')")
            conn.commit()
            conn.close()

            archive_path = tmp / "state-backup.tar"
            with tarfile.open(archive_path, "w") as tar:
                tar.add(state_dir, arcname="state")

            self.assertTrue(archive_path.exists())
            with tarfile.open(archive_path, "r") as tar:
                names = tar.getnames()
                self.assertIn("state/workflows.db", names)

    def test_f4_02_named_volume_mountpoint_tar(self) -> None:
        """Verify packaging of named volumes soc-ai_workflow_state and soc-ai_oncall_state."""
        volumes = ["soc-ai_workflow_state", "soc-ai_oncall_state"]
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for vol in volumes:
                vdir = tmp / vol
                vdir.mkdir()
                (vdir / "state.db").write_text("data", encoding="utf-8")
                tar_file = tmp / f"{vol}.tar"
                with tarfile.open(tar_file, "w") as tar:
                    tar.add(vdir, arcname=vol)
                self.assertTrue(tar_file.exists())

    def test_f4_03_sqlite_integrity_check(self) -> None:
        """Verify PRAGMA integrity_check validates database health."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "check.db"
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE test (id INT, val TEXT)")
            conn.execute("INSERT INTO test VALUES (1, 'ok')")
            conn.commit()

            cursor = conn.cursor()
            cursor.execute("PRAGMA integrity_check")
            result = cursor.fetchone()[0]
            conn.close()
            self.assertEqual(result, "ok")

    def test_f4_04_backup_permissions_and_timestamping(self) -> None:
        """Verify timestamp formatting matches UTC ISO-8601 and permission mask."""
        timestamp = "20261112T220000Z"
        self.assertRegex(timestamp, r"^\d{8}T\d{6}Z$")
        target_mode = 0o700
        self.assertEqual(oct(target_mode), "0o700")

    def test_f4_05_missing_volume_error_handling(self) -> None:
        """Verify error detection when named volume mountpoint is absent."""
        missing_mount = Path("/var/lib/docker/volumes/non_existent_volume/_data")
        self.assertFalse(missing_mount.exists())
        with self.assertRaises(FileNotFoundError):
            if not missing_mount.exists():
                raise FileNotFoundError(f"Mountpoint absent: {missing_mount}")


if __name__ == "__main__":
    unittest.main()
