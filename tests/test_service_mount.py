import contextlib
import io
import struct
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "windows/tools/camera_tests/K1_readonly"))
import c7_check  # noqa: E402  (also adds CT1_usb_first_contact to sys.path)
import ct1_common as c  # noqa: E402


class ServiceMountTests(unittest.TestCase):
    def setUp(self):
        self.files, self.expected = c7_check.stand_in_files()

    def _service_names(self, session):
        return [e["name"] for e in session.events if e["kind"] == "service_out"]

    def _vendor_names(self, session):
        return [e["name"] for e in session.events if e["kind"] == "usb_vendor_out"]

    def test_premounted_unit_sends_zero_mount_packets(self):
        session, msc, sim = c7_check.sim_run(self.files, self.expected)
        self.assertNotIn("stopped", session.results)
        self.assertEqual(msc.unexpected, [])
        self.assertEqual(sim.unexpected, [])
        self.assertEqual(sim.mount_log, [])
        self.assertNotIn("JIRITSU_MOUNT", self._service_names(session))
        self.assertNotIn("jiritsu_mount", session.results)
        self.assertTrue(session.results.get("verdict", "").startswith("2.03 CONFIRMED:"))
        self.assertEqual(self._vendor_names(session)[-1:], ["STOP_SENSER"])

    def test_unmounted_unit_mounts_once_completes_and_unmounts_before_stop(self):
        session, msc, sim = c7_check.sim_run(self.files, self.expected, fault="nomount")
        names = self._service_names(session)
        self.assertNotIn("stopped", session.results)
        self.assertEqual(msc.unexpected, [])
        self.assertEqual(sim.unexpected, [])
        self.assertEqual(sim.mount_log, ["0000", "0001"])
        self.assertFalse(sim.mounted)
        self.assertEqual(names.count("JIRITSU_MOUNT"), 2)
        self.assertEqual(names[-1], "JIRITSU_MOUNT")
        self.assertEqual(self._vendor_names(session)[-1:], ["STOP_SENSER"])
        self.assertTrue(session.results.get("verdict", "").startswith("2.03 CONFIRMED:"))
        self.assertEqual(
            session.results["jiritsu_mount"],
            {"status": 0, "status_name": "ok", "unmount_status": 0, "unmount_status_name": "ok"},
        )

    def test_unmounted_unit_with_mismatch_still_unmounts_before_stop(self):
        bad = dict(self.files)
        bad[c7_check.wire(c7_check.FILES[0][0])] = b"<not the 2.03 file/>"
        session, _msc, sim = c7_check.sim_run(bad, self.expected, fault="nomount")
        self.assertIn("known-answer", session.results.get("stopped", ""))
        self.assertEqual(sim.mount_log, ["0000", "0001"])
        self.assertFalse(sim.mounted)
        self.assertEqual(self._service_names(session)[-1], "JIRITSU_MOUNT")
        self.assertEqual(self._vendor_names(session)[-1:], ["STOP_SENSER"])

    def test_unmounted_unit_with_mid_session_error_still_unmounts_before_stop(self):
        def failing_body(cam):
            orig = c7_check.read_file

            def fail_second(camera, path):
                if path != c7_check.FILES[0][0]:
                    raise RuntimeError("simulated USB drop")
                return orig(camera, path)

            c7_check.read_file = fail_second
            try:
                c7_check.body(session_holder[0], cam, self.expected)
            finally:
                c7_check.read_file = orig

        import ct1_stage2_service as s2

        c.use_pmca()
        session = c.Session("sim", write=False, test=c7_check.TEST)
        session_holder = [session]
        senser = c7_check.sim_driver(self.files, {}, fault="nomount")
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                s2.service_session(session, senser, failing_body, c7_check.RULES)
            except c.StopTest as exc:
                session.results["stopped"] = str(exc)

        self.assertIn("no answer", session.results.get("stopped", ""))
        self.assertEqual(senser.mount_log, ["0000", "0001"])
        self.assertFalse(senser.mounted)
        self.assertEqual(self._service_names(session)[-1], "JIRITSU_MOUNT")
        self.assertEqual(self._vendor_names(session)[-1:], ["STOP_SENSER"])

    def test_failed_mount_stops_cleanly_without_unmount_and_sends_stop(self):
        session, _msc, sim = c7_check.sim_run(self.files, self.expected, fault="mountfail")
        stopped = session.results.get("stopped", "")
        self.assertIn("JIRITSU_MOUNT", stopped)
        self.assertIn("0x1000000d", stopped)
        self.assertIn("could not create /tmp/jiritsu", stopped)
        self.assertEqual(sim.mount_log, ["0000"])
        self.assertFalse(sim.mounted)
        self.assertEqual(
            self._service_names(session),
            ["READ_HASP", "SET_FILE_PATH", "GET_FILE2", "JIRITSU_MOUNT"],
        )
        self.assertEqual(self._vendor_names(session)[-1:], ["STOP_SENSER"])

    def test_guard_allows_only_0000_and_0001_and_refuses_format_and_card_mount(self):
        for form, allowed in (
            (b"\x00\x00", True),
            (b"\x00\x01", True),
            (b"\x01\x00", False),
            (b"\x01\x01", False),
            (b"\x00\x02", False),
            (b"\x00", False),
            (b"", False),
            (b"\x00\x00\x00", False),
        ):
            pkt = struct.pack("<HH", 0x1001, c7_check.JIRITSU_MOUNT) + form
            if allowed:
                self.assertEqual(c.classify_service_packet(c.PFUNC_ADJUST, pkt, c7_check.RULES), "JIRITSU_MOUNT")
            else:
                with self.assertRaises(c.GuardRefusal):
                    c.classify_service_packet(c.PFUNC_ADJUST, pkt, c7_check.RULES)

        for fmt_payload in (b"\x00", b"\x00\x00", b""):
            pkt = struct.pack("<HH", 0x1001, 0x4003) + fmt_payload
            with self.assertRaises(c.GuardRefusal):
                c.classify_service_packet(c.PFUNC_ADJUST, pkt, c7_check.RULES)

    def test_guard_stateful_mount_and_unmount_rules(self):
        mount_pkt = struct.pack("<HH", 0x1001, c7_check.JIRITSU_MOUNT) + c7_check.MOUNT_FORM
        unmount_pkt = struct.pack("<HH", 0x1001, c7_check.JIRITSU_MOUNT) + c7_check.UNMOUNT_FORM

        # Unmount without mount is refused
        session, _, sim = c7_check.sim_run(
            self.files,
            self.expected,
            runner=lambda cam: (
                c7_check._install_mount_guard(c.Session("s", write=False), cam),
                cam._sendAdjustControlPacket(0x1001, c7_check.JIRITSU_MOUNT, c7_check.UNMOUNT_FORM),
            ),
        )
        self.assertIn("did not mount", session.results.get("stopped", ""))
        self.assertEqual(sim.mount_log, [])

        # Double mount in live simulated session is refused
        session2, _, sim2 = c7_check.sim_run(
            self.files,
            self.expected,
            runner=lambda cam: (
                c7_check._install_mount_guard(c.Session("s", write=False), cam),
                cam._sendAdjustControlPacket(0x1001, c7_check.JIRITSU_MOUNT, c7_check.MOUNT_FORM),
                cam._sendAdjustControlPacket(0x1001, c7_check.JIRITSU_MOUNT, c7_check.MOUNT_FORM),
            ),
        )
        self.assertIn("second JIRITSU_MOUNT", session2.results.get("stopped", ""))
        self.assertEqual(sim2.mount_log, ["0000"])

        # Double mount in one session is refused
        g = c7_check.MountGuard.__new__(c7_check.MountGuard)
        g.mounted, g.rules, g._mount_used, g._unmount_used = False, c7_check.RULES, False, False
        with self.assertRaises(c.GuardRefusal):
            g.send(c.PFUNC_ADJUST, unmount_pkt)
        g.mounted = True
        with self.assertRaises(c.GuardRefusal):
            g.send(c.PFUNC_ADJUST, mount_pkt)

        # Second mount after unmount in the same session is also refused
        g.mounted, g._mount_used = False, True
        with self.assertRaises(c.GuardRefusal):
            g.send(c.PFUNC_ADJUST, mount_pkt)

    def test_status_names_include_mount_codes(self):
        for code in (0x10000004, 0x10000005, 0x1000000D, 0x1000000E):
            self.assertIn(code, c7_check.STATUS_NAMES)
            self.assertNotEqual(c7_check.STATUS_NAMES[code], "unknown status")

    def test_closing_note_premounted_keeps_original_wording(self):
        session, _msc, _sim = c7_check.sim_run(self.files, self.expected)
        self.assertEqual(c7_check.closing_note(session), "Nothing was written to the camera.")

    def test_closing_note_mount_fallback_clean_unmount(self):
        session, _msc, _sim = c7_check.sim_run(self.files, self.expected, fault="nomount")
        note = c7_check.closing_note(session)
        self.assertEqual(
            note,
            "/tmp/jiritsu was temporarily created and removed to mount the service partition; "
            "no firmware, settings, or camera memory were modified.",
        )
        self.assertNotIn("Nothing was written to the camera.", note)

    def test_closing_note_unmount_non_zero_status(self):
        session, _msc, sim = c7_check.sim_run(self.files, self.expected, fault="unmountfail")
        self.assertNotIn("stopped", session.results)
        self.assertEqual(sim.mount_log, ["0000", "0001"])
        note = c7_check.closing_note(session)
        self.assertIn("0x1000000e", note)
        self.assertIn("could not remove /tmp/jiritsu", note)
        self.assertIn("/tmp/jiritsu may remain", note)
        self.assertNotIn("was temporarily created and removed", note)

        session_umount_err = c.Session("sim", write=False, test=c7_check.TEST)
        session_umount_err.results["jiritsu_mount"] = {
            "status": 0,
            "status_name": "ok",
            "unmount_status": 0x10000005,
            "unmount_status_name": "service partition did not unmount",
        }
        note_5 = c7_check.closing_note(session_umount_err)
        self.assertIn("0x10000005", note_5)
        self.assertIn("service partition did not unmount", note_5)
        self.assertIn("/tmp/jiritsu may remain", note_5)

        session_none = c.Session("sim", write=False, test=c7_check.TEST)
        session_none.results["jiritsu_mount"] = {
            "status": 0,
            "status_name": "ok",
            "unmount_status": None,
            "unmount_status_name": "unknown status",
        }
        note_none = c7_check.closing_note(session_none)
        self.assertIn("None", note_none)
        self.assertIn("/tmp/jiritsu may remain", note_none)

    def test_closing_note_unmount_exception_and_missing_unmount(self):
        class FailingUnmountCamera:
            def _sendAdjustControlPacket(self, _cat, _code, _payload):
                raise RuntimeError("USB disconnect")

        guard = c7_check.MountGuard.__new__(c7_check.MountGuard)
        guard.mounted = True
        session = c.Session("sim", write=False, test=c7_check.TEST)
        session.results["jiritsu_mount"] = {"status": 0, "status_name": "ok"}
        with contextlib.redirect_stdout(io.StringIO()):
            c7_check.release_service_partition(session, FailingUnmountCamera(), guard)
        note = c7_check.closing_note(session)
        self.assertIn("RuntimeError: USB disconnect", note)
        self.assertIn("/tmp/jiritsu may remain", note)
        self.assertNotIn("was temporarily created and removed", note)

        session_no_unmount = c.Session("sim", write=False, test=c7_check.TEST)
        session_no_unmount.results["jiritsu_mount"] = {"status": 0, "status_name": "ok"}
        note_missing = c7_check.closing_note(session_no_unmount)
        self.assertIn("did not run", note_missing)
        self.assertIn("/tmp/jiritsu may remain", note_missing)

    def test_closing_note_failed_mount(self):
        session, _msc, _sim = c7_check.sim_run(self.files, self.expected, fault="mountfail")
        note = c7_check.closing_note(session)
        self.assertIn("0x1000000d", note)
        self.assertIn("could not create /tmp/jiritsu", note)
        self.assertIn("did not succeed", note)
        self.assertNotIn("Nothing was written to the camera.", note)

    def test_main_prints_expected_closing_line_for_premounted_and_fallback(self):
        for fault, expected_line in (
            (None, "Nothing was written to the camera."),
            (
                "nomount",
                "/tmp/jiritsu was temporarily created and removed to mount the service partition; "
                "no firmware, settings, or camera memory were modified.",
            ),
            (
                "unmountfail",
                "No firmware, settings, or camera memory were modified, but JIRITSU_MOUNT (unmount) "
                "returned 0x1000000e (could not remove /tmp/jiritsu); /tmp/jiritsu may remain on the camera.",
            ),
        ):
            c.use_pmca()
            senser = c7_check.sim_driver(self.files, {}, fault=fault)
            orig_session = c.Session

            def make_session(stage, write=True, root=None, test="CT1"):
                return orig_session(stage, write=False, root=root, test=test)

            out = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["c7_check.py", "--go", "--firmware-shown", "2.03"]),
                mock.patch.object(c7_check, "EXPECTED", self.expected),
                mock.patch.object(c7_check.s2, "connect", return_value=senser),
                mock.patch.object(c, "Session", side_effect=make_session),
                mock.patch.object(c, "print_pnp", return_value=[]),
                mock.patch.object(time, "sleep", return_value=None),
                contextlib.redirect_stdout(out),
            ):
                c7_check.main()
            self.assertIn(expected_line, out.getvalue().splitlines())


if __name__ == "__main__":
    unittest.main()
