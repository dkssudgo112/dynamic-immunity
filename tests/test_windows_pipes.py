"""Windows logon-scoped native clients, with portable checks for the observable directory contract."""
import asyncio
import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

from dynamic_immunity.control.model import digest
from dynamic_immunity.onboarding import stream_access, windows_pipes

NAME = "di-"+"a"*40
PROFILE = "b"*64
NOW = 1800000000


class Directory(unittest.TestCase):
    def test_only_one_local_service_slot_and_pinned_server_identity(self):
        target = {"windows_pipe": "company-{service}", "server_sid": "S-1-5-21-77-22-11-1002",
                  "server_image": r"C:\Program Files\Service\service.exe"}
        stream_access.validate_pipe(target)
        stream_access.validate_pipe(dict(target, windows_pipe=r"MSSQL${service}\sql\query"))
        for bad in ({"windows_pipe": "{service}"}, {"windows_pipe": r"\\remote\pipe\db-{service}"},
                    {"windows_pipe": "company-{service}{service}"}, {"windows_pipe": r"ops-{service}\..\db"},
                    {"server_sid": "Everyone"}, {"server_image": r"\\remote\work\app.exe"},
                    {"server_image": r"C:\local\..\other\app.exe"}, {"server_image": "app.exe"},
                    {"server_image": "C:\\app.exe:other.exe"}, {"server": "remote"}):
            with self.subTest(change=bad), self.assertRaises(ValueError):
                stream_access.validate_pipe(dict(target, **bad))
    def test_endpoint_is_bound_to_profile_lifetime_and_service(self):
        record = {"format": windows_pipes.FORMAT, "profile": PROFILE, "until": NOW+12, "pipes": {"finance": NAME}}
        value = windows_pipes.lookup_record(record, "finance", PROFILE, NOW)
        self.assertEqual(value["pipe"], "\\\\.\\pipe\\"+NAME)
        for bad in ({"profile": "d"*64}, {"until": NOW}, {"until": NOW+100}, {"pipes": {}},
                    {"pipes": {"finance": "\\\\remote\\pipe\\service"}}, {"pipes": {"finance": "di-../service"}},
                    {"pipes": {"finance": NAME.upper()}}, {"forward": "outside"}):
            with self.subTest(change=bad), self.assertRaises(ValueError):
                windows_pipes.lookup_record(dict(record, **bad), "finance", PROFILE, NOW)
        for alias in ("../finance", "finance:123", stream_access.DIRECTORY):
            with self.assertRaises(ValueError):
                windows_pipes.lookup_record(dict(record, pipes={alias: NAME}), alias, PROFILE, NOW)

    def test_require_one_distinct_logon_sid_and_no_fallback_to_user_group(self):
        group = ("session", -1073741820)
        self.assertEqual(windows_pipes._user([("ordinary", 7), group]), "session")
        for values in ([], [("ordinary", 4)], [group, group]):
            with self.assertRaises(ValueError):
                windows_pipes._user(values)

    @unittest.skipIf(os.name == "nt", "requires a non-Windows process")
    def test_no_simulated_pipe_on_unavailable_platform(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"new"
            with self.assertRaises(ValueError):
                windows_pipes.initialize(path)
            self.assertFalse(path.exists())


@unittest.skipUnless(os.name == "nt" and importlib.util.find_spec("win32pipe"), "native Windows with pywin32")
class WindowsClient(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name).resolve()/"agent"
        self.assertFalse(windows_pipes.initialize(self.path)["active"])
        self.security = windows_pipes.Security()

    def test_private_directory_owner_and_second_agent(self):
        with self.assertRaises(ValueError):
            windows_pipes.initialize(self.path)
        with self.security.lock(self.path), self.assertRaises(OSError), self.security.lock(self.path):
            self.fail("two publishers received the same directory")
        self.assertFalse((self.path/windows_pipes.LOCK).exists())
        path = self.path/"tls"/"test.key"
        path.touch()
        self.security.private(path)
        sec = self.security.security
        owned = sec.ConvertStringSecurityDescriptorToSecurityDescriptor(
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)", 1)
        sec.SetFileSecurity(str(path), sec.DACL_SECURITY_INFORMATION, owned)
        self.security.private(path)
        sd = sec.ConvertStringSecurityDescriptorToSecurityDescriptor("D:P(A;;GR;;;WD)(A;;FA;;;OW)", 1)
        sec.SetFileSecurity(str(path), sec.DACL_SECURITY_INFORMATION, sd)
        with self.assertRaises(ValueError):
            self.security.private(path)

    def test_duplicate_pipe_is_refused_and_dacl_contains_session(self):
        sec = self.security.security
        handle = self.security.create(NAME, True)
        try:
            acl = sec.GetSecurityInfo(handle.fileno(), sec.SE_KERNEL_OBJECT,
                                      sec.DACL_SECURITY_INFORMATION).GetSecurityDescriptorDacl()
            sids = {sec.ConvertSidToStringSid(acl.GetAce(i)[2]) for i in range(acl.GetAceCount())}
            self.assertEqual(sids, {self.security.logon, "S-1-3-4"})
            with self.assertRaises(OSError):
                self.security.create(NAME, True)
        finally:
            handle.close()

    def test_a_different_logon_cannot_open_the_pipe(self):
        # Apply a foreign logon scope to an empty disposable pipe, then use the real current token.
        self.security.pipes = self.security._attributes("D:P(A;;GRGW;;;S-1-5-5-12345-67890)(A;;RC;;;OW)")
        handle = self.security.create(NAME, True)
        try:
            with self.assertRaises(self.security.types.error) as denied:
                self.security.file.CreateFile(windows_pipes.PREFIX+NAME, 0xC0000000, 0, None, 3, 0, None)
            self.assertEqual(denied.exception.winerror, 5)
        finally:
            handle.close()

    def test_backend_requires_the_approved_executable_and_token(self):
        actual = {"windows_pipe": "di-{service}", "server_sid": self.security.account,
                  "server_image": str(Path(sys.executable).resolve())}
        for replacement in ({"server_sid": "S-1-5-21-0-0-0-12345"}, {"server_image": r"C:\other\service.exe"}, {}):
            pipe = self.security.create(NAME, True)
            try:
                if replacement:
                    with self.assertRaises(ValueError):
                        windows_pipes._server_pipe(dict(actual, **replacement), "a"*40)
                else:
                    windows_pipes._server_pipe(actual, "a"*40).Close()
            finally:
                pipe.close()

    async def test_power_shell_client_receives_server_first_bytes_and_agent_unpublishes(self):
        tls = self.path/"tls"
        for file in ("client.pem", "client.key", "gateway-ca.pem"):
            (tls/file).touch()
        profile = {"test": "local"}
        seen = Mock()

        async def serve(pair):
            reader, writer = pair
            writer.write(b"ready\n")
            await writer.drain()
            data = await reader.readexactly(5)
            seen(data)
            writer.write(b"done\n")
            await writer.drain()
            await reader.read(1)

        with windows_pipes.owner(self.path, tls, profile) as folder:
            binding = folder.bind(["unix", "1"*64], serve, asyncio.Semaphore(4))
            try:
                folder.publish({"finance": binding}, time.time()+20)
                entry = windows_pipes.lookup(self.path, "finance", digest(profile))
                with (self.path/windows_pipes.INDEX).open("rb") as held:
                    loop = asyncio.get_running_loop()
                    loop.call_later(.03, held.close)
                    await folder.update({"finance": binding}, time.time()+20)
                self.assertEqual(windows_pipes.lookup(self.path, "finance", digest(profile))["name"], entry["name"])
                cmd = """
$p = [IO.Pipes.NamedPipeClientStream]::new('.', $env:DI_TRIAL_NAME, [IO.Pipes.PipeDirection]::InOut)
$p.Connect(5000)
$r = [IO.StreamReader]::new($p)
if ($r.ReadLine() -ne 'ready') { exit 4 }
$b = [Text.Encoding]::ASCII.GetBytes('hello')
$p.Write($b,0,$b.Length)
$p.Flush()
if ($r.ReadLine() -ne 'done') { exit 5 }
$p.Dispose()
"""
                await asyncio.to_thread(subprocess.run, ["pwsh", "-NoProfile", "-NonInteractive", "-Command", cmd],
                                        env=dict(os.environ, DI_TRIAL_NAME=entry["name"]), timeout=12, check=True)
                seen.assert_called_once_with(b"hello")
                folder.publish({}, 0)
                with self.assertRaises(ValueError):
                    windows_pipes.lookup(self.path, "finance", digest(profile))
            finally:
                await binding.close()
        self.assertFalse((self.path/windows_pipes.INDEX).exists())
