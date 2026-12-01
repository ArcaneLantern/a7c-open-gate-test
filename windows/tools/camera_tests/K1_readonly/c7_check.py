"""A7C (ILCE-7C, firmware 2.03) kit 1: read-only service-mode check. No firmware, settings, or camera memory are modified.

Port of the A7 III kit 1 (a7m3_map/camera_tests/K1_readonly/m3_check.py, m3kit1_v1). Same session, same file-read
commands, same guard. Changes for the A7C:
  - the file-read answers 'missing', 'too large for the camera's service buffer' and 'changed during the read' are
    named and kept apart from 'differs', so a 17 MB av-cam.bin the camera cannot buffer is reported as NOT COMPARED
    instead of NOT MATCHING (status codes from the A7C's libJiritsu.so adj_cmd_get_file2 at 0x5fe8, a7c_map C7-F006);
  - if DeviceInfo.xml returns 0x10000004 (service partition did not mount because /tmp/jiritsu does not exist),
    JIRITSU_MOUNT (0x1001/0x4002) is sent lazily with 00 00 to create and mount /tmp/jiritsu, DeviceInfo.xml is
    read once more, and 00 01 unmounts and removes /tmp/jiritsu in finally: before STOP_SENSER. Units that already
    have /tmp/jiritsu receive zero JIRITSU_MOUNT packets.

What it does, in one service session (camera in USB Mass Storage mode):
  1. switches the camera into service mode and logs in with PMCA-RE's public keys (as for the A7 IV / A7 III kits);
  2. READ_HASP (product information);
  3. reads these files, one after another, and compares each with the 2.03 update (size + SHA-256):
       /usr/share/pmbp/DeviceInfo.xml   known answer: if it differs or cannot be read, nothing more is read
       /usr/lib/libJiritsu.so           the library that implements the service file commands
       /usr/lib/libsencore.so           the service-mode library
       /usr/codec/vcd_firmware.bin      the video codec firmware (byte-identical to the A7 III 4.04's)
       /system/av-cam.bin               the imaging/recording program (17 MB)
       /setting/DmmConfig.bin           memory configuration (optional: may be missing)
       /proc/cpuinfo, /proc/iomem       expected empty (optional)
  4. if this session mounted /tmp/jiritsu, unmounts and removes it (JIRITSU_MOUNT 00 01);
  5. always sends the stop request.

Only four service commands can leave the PC: READ_HASP, SET_FILE_PATH (for the paths above only), GET_FILE2, and
JIRITSU_MOUNT (00 00 once if DeviceInfo.xml returns 0x10000004, and 00 01 once on exit if this session mounted it).
The guards in CT1_usb_first_contact/ct1_common.py and MountGuard here refuse anything else before a byte is sent.
No setting, firmware, file, or camera memory is written (on units without /tmp/jiritsu, JIRITSU_MOUNT temporarily
creates and removes that mount directory); no settings backup is read (it would carry personal data).

  python -I -B c7_check.py --dry-run                    list exactly what would be sent (simulated camera)
  python -I -B c7_check.py --selftest                   run the checks against the simulated camera
  python -I -B c7_check.py --list                       show which Sony USB devices libusb sees; sends nothing
  python -I -B c7_check.py --go --firmware-shown 2.03   the real run

Results: windows/camera_private/C7K1_<time>_check/ (manifest.json, transcript.jsonl, small files). Large files are
not saved, only their size and SHA-256.
"""
import argparse
import contextlib
import hashlib
import io
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "CT1_usb_first_contact"))
import ct1_common as c                 # noqa: E402  guards, session log, pinned PMCA-RE
import ct1_stage2_service as s2        # noqa: E402  connect(), service_session(), libusb_devices()

KIT = "c7kit1_v1"
TEST = "C7K1"
EXPECTED_MODEL = "ILCE-7C"
EXPECTED_FIRMWARE = "2.03"
EXPECTED = json.loads((HERE / "expected_203.json").read_text(encoding="utf-8"))["files"]
c.PREDICTIONS = HERE / "predictions.json"       # the manifest records this kit's predictions
KEEP_MAX = 1 << 20                              # files up to 1 MB are saved; larger ones are hashed only

# (camera path, required, known answer)
FILES = (
    ("/usr/share/pmbp/DeviceInfo.xml", True, True),
    ("/usr/lib/libJiritsu.so", True, False),
    ("/usr/lib/libsencore.so", True, False),
    ("/usr/codec/vcd_firmware.bin", True, False),
    ("/system/av-cam.bin", True, False),
    ("/setting/DmmConfig.bin", False, False),
    ("/proc/cpuinfo", False, False),
    ("/proc/iomem", False, False),
)

JIRITSU_MOUNT = 0x4002                            # @JIRITSU_MOUNT in libsencore.so (0x330a0 / 0x51864)
MOUNT_FORM, UNMOUNT_FORM = b"\x00\x00", b"\x00\x01"
ST_NO_MOUNT = 0x10000004

# Inner status words (A7C libJiritsu.so adj_cmd_get_file2 0x5fe8 and cmd_mount 0x64d0):
STATUS_NAMES = {
    0: "read",
    ST_NO_MOUNT: "service partition did not mount",
    0x10000005: "service partition did not unmount",
    0x10000006: "missing (stat failed)",
    0x10000008: "could not be opened",
    0x1000000A: "changed during the read",
    0x1000000D: "could not create /tmp/jiritsu",
    0x1000000E: "could not remove /tmp/jiritsu",
    0x10000015: "too large for the camera's service buffer",
}


def wire(path):
    """The path as the file commands expect it: relative to /tmp/jiritsu."""
    return b"../.." + path.encode("ascii")


PATHS = tuple(wire(p) for p, _r, _k in FILES)

# The complete list of service packets this kit may send: (packet type, category, code) -> (name, payload test).
# Category 0x1001 codes are the A7C's own (libsencore.so routing rows, a7c_map C7-F004, identical to the A7 III's
# and the A7 IV's): 0x4002 JIRITSU_MOUNT (00 00 / 00 01 only), 0x400F SET_FILE_PATH, 0x4011 GET_FILE2. The write
# (0x4010), delete (0x4012) and format (0x4003) commands, and memory-card mount (01 00) are refused.
RULES = {
    (c.PFUNC_PRODUCT_INFO, 0x0000, 0x001F): ("READ_HASP", lambda p: p == b"\x00"),
    (c.PFUNC_ADJUST, 0x1001, 0x400F): ("SET_FILE_PATH", lambda p: p[:1] == b"\x00" and p[1:] in PATHS),
    (c.PFUNC_ADJUST, 0x1001, 0x4011): ("GET_FILE2", lambda p: p == b"\x00\xff\x00"),
    (c.PFUNC_ADJUST, 0x1001, JIRITSU_MOUNT): ("JIRITSU_MOUNT", lambda p: p in (MOUNT_FORM, UNMOUNT_FORM)),
}


class MountGuard(c.ServiceGuard):
    """Extends CT1's ServiceGuard with stateful JIRITSU_MOUNT enforcement: at most one 00 00 mount per session,
    and 00 01 unmount only once if this session mounted the service partition."""

    def __init__(self, senser_device, session, rules=None):
        super().__init__(senser_device, session, rules)
        self.mounted = False
        self._mount_used = False
        self._unmount_used = False

    def send(self, pFunc, data, oData=None):
        name = c.classify_service_packet(pFunc, data, self.rules)  # raises before any write
        if name == "JIRITSU_MOUNT":
            form = bytes(data[4:])
            if form == MOUNT_FORM and (self.mounted or getattr(self, "_mount_used", False)):
                raise c.GuardRefusal("a second JIRITSU_MOUNT in one session")
            if form == UNMOUNT_FORM and (not self.mounted or getattr(self, "_unmount_used", False)):
                raise c.GuardRefusal("JIRITSU_MOUNT unmount form when this session did not mount the service partition")
            if form == MOUNT_FORM:
                self._mount_used = True
            elif form == UNMOUNT_FORM:
                self._unmount_used = True
            try:
                response, out = super().send(pFunc, data, oData)
            finally:
                if form == UNMOUNT_FORM:
                    self.mounted = False
            status = struct.unpack_from("<I", out)[0] if len(out) >= 4 else None
            if response == 0 and form == MOUNT_FORM and status == 0:
                self.mounted = True
            return response, out
        return super().send(pFunc, data, oData)


def safe_name(path):
    return path.strip("/").replace("/", "_")


def read_file(camera, path):
    """SET_FILE_PATH then GET_FILE2. Returns (status, payload)."""
    camera._sendAdjustControlPacket(0x1001, 0x400F, b"\x00" + wire(path))
    answer = camera._sendAdjustControlPacket(0x1001, 0x4011, b"\x00\xff\x00")
    status = struct.unpack_from("<I", answer)[0] if len(answer) >= 4 else None
    return status, answer[4:]


def _mount_status_name(status):
    return "ok" if status == 0 else STATUS_NAMES.get(status, "unknown status")


def mount_service_partition(session, camera):
    """Lazy JIRITSU_MOUNT (00 00) fallback after DeviceInfo.xml returns 0x10000004.

    On ILCE-7C 2.03, /sbin/init mounts /dev/nflasha10 (vfat) on /tmp and nothing creates /tmp/jiritsu.
    adj_cmd_get_file2 mounts /dev/nflasha6 on /tmp/jiritsu without calling sys_dir_create first, whereas
    cmd_mount (00 00) creates /tmp/jiritsu and mounts /dev/nflasha6 there.
    """
    session.say("  service partition is not mounted (status 0x%08x); sending JIRITSU_MOUNT (00 00) and reading again"
                % ST_NO_MOUNT)
    answer = camera._sendAdjustControlPacket(0x1001, JIRITSU_MOUNT, MOUNT_FORM)
    mount_status = struct.unpack_from("<I", answer)[0] if len(answer) >= 4 else None
    mount_name = _mount_status_name(mount_status)
    session.results["jiritsu_mount"] = {"status": mount_status, "status_name": mount_name}
    status_hex = "0x%08x" % mount_status if isinstance(mount_status, int) else str(mount_status)
    session.say("  JIRITSU_MOUNT (mount): status %s (%s)" % (status_hex, mount_name))
    if mount_status != 0:
        raise c.StopTest("JIRITSU_MOUNT (mount) failed with status %s (%s); nothing more is read"
                         % (status_hex, mount_name))


def release_service_partition(session, camera, guard):
    """Unmount /tmp/jiritsu (00 01) if this session mounted it. Never masks a prior StopTest."""
    if not guard.mounted:
        return
    try:
        answer = camera._sendAdjustControlPacket(0x1001, JIRITSU_MOUNT, UNMOUNT_FORM)
        unmount_status = struct.unpack_from("<I", answer)[0] if len(answer) >= 4 else None
        unmount_name = _mount_status_name(unmount_status)
        session.results.setdefault("jiritsu_mount", {}).update(
            unmount_status=unmount_status, unmount_status_name=unmount_name)
        status_hex = "0x%08x" % unmount_status if isinstance(unmount_status, int) else str(unmount_status)
        session.say("  JIRITSU_MOUNT (unmount): status %s (%s)" % (status_hex, unmount_name))
    except Exception as exc:
        session.results.setdefault("jiritsu_mount", {})["unmount_error"] = "%s: %s" % (type(exc).__name__, exc)
        session.say("  JIRITSU_MOUNT (unmount) failed (%s); the service partition may stay mounted until power-off"
                    % exc)


def closing_note(session):
    """Summary line printed after a completed live run."""
    jm = session.results.get("jiritsu_mount")
    if not jm:
        return "Nothing was written to the camera."
    status = jm.get("status")
    if status != 0:
        status_hex = "0x%08x" % status if isinstance(status, int) else str(status)
        status_name = jm.get("status_name") or _mount_status_name(status)
        return ("JIRITSU_MOUNT (mount) did not succeed (%s, %s); no firmware, settings, or camera memory "
                "were modified." % (status_hex, status_name))
    if jm.get("unmount_status") == 0 and not jm.get("unmount_error"):
        return ("/tmp/jiritsu was temporarily created and removed to mount the service partition; "
                "no firmware, settings, or camera memory were modified.")
    if jm.get("unmount_error"):
        return ("No firmware, settings, or camera memory were modified, but JIRITSU_MOUNT (unmount) "
                "failed (%s); /tmp/jiritsu may remain on the camera." % jm["unmount_error"])
    if "unmount_status" in jm:
        ustatus = jm.get("unmount_status")
        status_hex = "0x%08x" % ustatus if isinstance(ustatus, int) else str(ustatus)
        uname = jm.get("unmount_status_name") or _mount_status_name(ustatus)
        return ("No firmware, settings, or camera memory were modified, but JIRITSU_MOUNT (unmount) "
                "returned %s (%s); /tmp/jiritsu may remain on the camera." % (status_hex, uname))
    return ("No firmware, settings, or camera memory were modified, but JIRITSU_MOUNT (unmount) "
            "did not run; /tmp/jiritsu may remain on the camera.")


def outcome(row, want):
    """match / differs / not compared (camera answered with a non-zero status) / no reference."""
    if row.get("status") not in (0, None):
        return "not compared"
    if want is None:
        return "no reference"
    return "match" if (row["bytes"], row["sha256"]) == (want["bytes"], want["sha256"]) else "differs"


def _install_mount_guard(session, camera):
    existing = getattr(getattr(getattr(camera, "dev", None), "sendSenserPacket", None), "__self__", None)
    if isinstance(existing, MountGuard):
        return existing
    return MountGuard(camera.dev, session, RULES)


def body(session, camera, expected):
    guard = _install_mount_guard(session, camera)
    try:
        _body_reads(session, camera, expected)
    finally:
        release_service_partition(session, camera, guard)


def _body_reads(session, camera, expected):
    hasp = camera.readHasp()
    session.save_bytes("hasp.bin", hasp)
    session.results["hasp_bytes"] = len(hasp)
    rows = session.results["files"] = []
    for path, required, known in FILES:
        session.say("Reading %s" % path)
        row = {"path": path, "required": required}
        rows.append(row)
        try:
            status, data = read_file(camera, path)
            if known and status == ST_NO_MOUNT:
                digest = hashlib.sha256(data).hexdigest()
                row.update(status=status, status_name=STATUS_NAMES.get(status, "unknown status"),
                           bytes=len(data), sha256=digest, outcome="not compared")
                if expected.get(path):
                    row["matches_203"] = False
                mount_service_partition(session, camera)
                status, data = read_file(camera, path)
        except (c.GuardRefusal, c.StopTest):
            raise
        except Exception as exc:
            row["error"] = "%s: %s" % (type(exc).__name__, exc)
            session.say("  no answer: %s" % row["error"])
            raise c.StopTest("a file read got no answer; stopping (nothing is retried)")
        digest = hashlib.sha256(data).hexdigest()
        row.update(status=status, status_name=STATUS_NAMES.get(status, "unknown status"), bytes=len(data), sha256=digest)
        want = expected.get(path)
        row["outcome"] = outcome(row, want)
        if want:
            row["matches_203"] = row["outcome"] == "match"
        if data and len(data) <= KEEP_MAX:
            session.save_bytes("file_%s.bin" % safe_name(path), data)
        tail = {"match": "  = 2.03", "differs": "  DIFFERS from 2.03", "no reference": "",
                "not compared": "  NOT COMPARED: %s" % row["status_name"]}[row["outcome"]]
        session.say("  status %s, %d bytes, SHA-256 %s%s" % (
            "0x%08x" % status if isinstance(status, int) else status, len(data), digest[:16], tail))
        if known and row["outcome"] == "not compared":
            raise c.StopTest("the known-answer file %s could not be read: status 0x%08x (%s); nothing more is read"
                             % (path, status, row["status_name"]))
        if known and row["outcome"] != "match":
            raise c.StopTest("the known-answer file %s does not match the 2.03 update; nothing more is read" % path)
    required = [r for r in rows if r["required"]]
    differs = [r["path"] for r in required if r["outcome"] == "differs"]
    unread = ["%s (%s)" % (r["path"], r["status_name"]) for r in required if r["outcome"] == "not compared"]
    if differs:
        verdict = "NOT MATCHING: %s" % ", ".join(differs)
        if unread:
            verdict += "; not compared: %s" % ", ".join(unread)
    elif unread:
        verdict = ("2.03 CONFIRMED BY THE FILES THAT COULD BE READ; not compared: %s" % ", ".join(unread))
    else:
        verdict = "2.03 CONFIRMED: every required file equals the 2.03 update"
    session.results["verdict"] = verdict
    session.say("Verdict: " + verdict)


# ------------------------------------------------------------ simulated camera

def stand_in_files():
    """Files for the simulated camera. In the analysis tree the real 2.03 files are used; in the published kit
    (no firmware bytes shipped) stand-ins of the right size are generated and their hashes used as 'expected'."""
    import os
    ext = Path(os.environ.get("C7_EXTRACTED", HERE.parents[1] / "work" / "extracted" / "a7c_203"))
    files, expected = {}, dict(EXPECTED)
    for path, _r, _k in FILES:
        want = EXPECTED.get(path)
        if want is None:
            files[wire(path)] = b""
            continue
        real = ext / want["from_update"]
        if real.is_file():
            files[wire(path)] = real.read_bytes()
        else:
            seed = hashlib.sha256(path.encode()).digest()
            data = (seed * (want["bytes"] // len(seed) + 1))[:want["bytes"]]
            files[wire(path)] = data
            expected[path] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return files, expected


def sim_driver(files, statuses, fault=None):
    """The CT1 simulated service device; paths in `statuses` answer that inner status word with no data.
    fault='nomount' simulates a camera without /tmp/jiritsu (0x10000004 until JIRITSU_MOUNT 00 00);
    fault='mountfail' simulates JIRITSU_MOUNT 00 00 failing with 0x1000000D;
    fault='unmountfail' simulates JIRITSU_MOUNT 00 01 failing with 0x1000000E."""
    import ct1_sim

    class StatusSim(ct1_sim.SimDriver):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.mounted = fault not in ("nomount", "mountfail", "unmountfail")
            self.mount_log = []

        def _handle(self, pfunc, body):
            try:
                name = c.classify_service_packet(pfunc, body, self.rules)
            except c.GuardRefusal as exc:
                self.unexpected.append(("service packet", pfunc, body[:16].hex(), str(exc)))
                return 0xEE, b""
            if name == "JIRITSU_MOUNT":
                form = bytes(body[4:])
                self.mount_log.append(form.hex())
                if form == MOUNT_FORM:
                    if fault == "mountfail":
                        return 0, struct.pack("<I", 0x1000000D)
                    self.mounted = True
                else:
                    self.mounted = False
                    if fault == "unmountfail":
                        return 0, struct.pack("<I", 0x1000000E)
                return 0, struct.pack("<I", 0)
            if name == "GET_FILE2":
                if not self.mounted:
                    return 0, struct.pack("<I", ST_NO_MOUNT)
                if self._path in statuses:
                    return 0, struct.pack("<I", statuses[self._path])
            return super()._handle(pfunc, body)

    return StatusSim("senser", files=files, rules=RULES)


def sim_run(files, expected, statuses=None, fault=None, runner=None):
    """One full run against the simulated camera. Returns (session, msc driver, service driver)."""
    import ct1_sim
    c.use_pmca()
    session = c.Session("sim", write=False, test=TEST)
    msc = ct1_sim.SimDriver("msc")
    senser = sim_driver(files, statuses or {}, fault=fault)
    fn = runner or (lambda cam: body(session, cam, expected))
    with contextlib.redirect_stdout(io.StringIO()):
        s2.phase_a(session, msc)
        try:
            s2.service_session(session, senser, fn, RULES)
        except c.StopTest as exc:
            session.results["stopped"] = str(exc)
    return session, msc, senser


def dry_run_lines():
    files, expected = stand_in_files()
    session, msc, senser = sim_run(files, expected)
    if msc.unexpected or senser.unexpected:
        raise AssertionError("simulated camera saw something off the list: %r" % (msc.unexpected + senser.unexpected))
    lines, device, auth = [], None, 0

    def flush():
        nonlocal auth
        if auth:
            lines.append("  %d authentication packets of 516 bytes on bulk endpoint 0 "
                         "(PMCA-RE SonySenserAuthDevice.authenticate)" % auth)
            auth = 0

    for e in session.events:
        if e.get("dev") and e["dev"] != device:
            flush()
            device = e["dev"]
            lines.append("To the mass-storage device (after SCSI TEST UNIT READY and INQUIRY):" if device == "msc"
                         else "To the service device:")
        if e["kind"] == "usb_vendor_out":
            flush()
            lines.append("  vendor request out: request %d, value %s, index %s, no data  (%s)"
                         % (e["request"], e["value"], e["index"], e["name"]))
        elif e["kind"] == "usb_out" and e["bytes"] == 516:
            auth += 1
        elif e["kind"] == "service_out":
            flush()
            b = bytes.fromhex(e["hex"])
            lines.append("  service packet type 0x%02x, body %s  (%s%s)" % (
                e["pfunc"], b[:8].hex(" ") + (" ..." if len(b) > 8 else ""), e["name"],
                ": " + b[5:].decode() if e["name"] == "SET_FILE_PATH" else ""))
    flush()
    return lines, session


def selftest():
    failures = []

    def check(name, ok, detail=""):
        print("%-66s %s%s" % (name, "pass" if ok else "FAIL", ("  " + detail) if detail and not ok else ""))
        if not ok:
            failures.append(name)

    files, expected = stand_in_files()
    # 1. normal run (pre-mounted unit: zero JIRITSU_MOUNT packets)
    session, msc, senser = sim_run(files, expected)
    rows = session.results.get("files", [])
    check("normal run reads all %d files" % len(FILES), len(rows) == len(FILES), str(session.results.get("stopped")))
    check("normal run verdict is 2.03 CONFIRMED", session.results.get("verdict", "").startswith("2.03 CONFIRMED:"))
    check("simulated camera saw nothing off the list", not msc.unexpected and not senser.unexpected)
    names = [e["name"] for e in session.events if e["kind"] == "service_out"]
    check("pre-mounted unit sends only READ_HASP / SET_FILE_PATH / GET_FILE2",
          set(names) <= {"READ_HASP", "SET_FILE_PATH", "GET_FILE2"} and names.count("GET_FILE2") == len(FILES)
          and senser.mount_log == [])
    vendor = [e["name"] for e in session.events if e["kind"] == "usb_vendor_out"]
    check("stop request sent at the end", vendor[-1:] == ["STOP_SENSER"])
    check("pre-mounted closing note says nothing was written",
          closing_note(session) == "Nothing was written to the camera.")
    # 2a. known answer differs -> stop after the first file
    bad = dict(files)
    bad[wire(FILES[0][0])] = b"<not the 2.03 file/>"
    session, _m, _s = sim_run(bad, expected)
    check("known-answer mismatch stops after the first read",
          len(session.results.get("files", [])) == 1 and "known-answer" in session.results.get("stopped", ""))
    vendor = [e["name"] for e in session.events if e["kind"] == "usb_vendor_out"]
    check("  ... and still sends the stop request", vendor[-1:] == ["STOP_SENSER"])
    # 2b. known answer still cannot be read after mount -> report camera status, not a firmware mismatch
    session, _m, senser = sim_run(files, expected, {wire(FILES[0][0]): ST_NO_MOUNT})
    rows = session.results.get("files", [])
    stopped = session.results.get("stopped", "")
    check("known-answer mount failure is named",
          len(rows) == 1 and rows[0]["status_name"] == "service partition did not mount"
          and rows[0]["outcome"] == "not compared", stopped)
    check("known-answer read failure is not called a mismatch",
          "could not be read" in stopped and "0x10000004" in stopped and "does not match" not in stopped, stopped)
    vendor = [e["name"] for e in session.events if e["kind"] == "usb_vendor_out"]
    check("  ... and still unmounts and sends the stop request",
          senser.mount_log == ["0000", "0001"] and not senser.mounted and vendor[-1:] == ["STOP_SENSER"])
    # 2c. unmounted unit (no /tmp/jiritsu -> 0x10000004 -> JIRITSU_MOUNT 00 00 -> retry -> 2.03 CONFIRMED -> 00 01)
    session, msc, senser = sim_run(files, expected, fault="nomount")
    names = [e["name"] for e in session.events if e["kind"] == "service_out"]
    vendor = [e["name"] for e in session.events if e["kind"] == "usb_vendor_out"]
    check("unmounted unit: lazy mount -> 2.03 CONFIRMED -> unmount",
          not session.results.get("stopped") and not msc.unexpected and not senser.unexpected
          and session.results.get("verdict", "").startswith("2.03 CONFIRMED:")
          and senser.mount_log == ["0000", "0001"] and not senser.mounted
          and names.count("JIRITSU_MOUNT") == 2 and names[-1] == "JIRITSU_MOUNT"
          and vendor[-1:] == ["STOP_SENSER"])
    note = closing_note(session)
    check("unmounted closing note mentions temporary /tmp/jiritsu",
          "/tmp/jiritsu" in note and "Nothing was written to the camera." not in note, note)
    # 2d. unmounted unit + mid-session mismatch -> still unmounts before STOP_SENSER
    session, _m, senser = sim_run(bad, expected, fault="nomount")
    names = [e["name"] for e in session.events if e["kind"] == "service_out"]
    vendor = [e["name"] for e in session.events if e["kind"] == "usb_vendor_out"]
    check("unmounted unit + mismatch: still unmounts before STOP_SENSER",
          "known-answer" in session.results.get("stopped", "")
          and senser.mount_log == ["0000", "0001"] and not senser.mounted
          and names[-1] == "JIRITSU_MOUNT" and vendor[-1:] == ["STOP_SENSER"])
    # 2e. unmounted unit where JIRITSU_MOUNT 00 00 fails -> stops cleanly, no 00 01 sent, still sends STOP_SENSER
    session, _m, senser = sim_run(files, expected, fault="mountfail")
    names = [e["name"] for e in session.events if e["kind"] == "service_out"]
    vendor = [e["name"] for e in session.events if e["kind"] == "usb_vendor_out"]
    stopped = session.results.get("stopped", "")
    check("mount failure: stops cleanly with status, no unmount, STOP_SENSER sent",
          "JIRITSU_MOUNT" in stopped and "0x1000000d" in stopped and "could not create /tmp/jiritsu" in stopped
          and senser.mount_log == ["0000"] and not senser.mounted
          and names == ["READ_HASP", "SET_FILE_PATH", "GET_FILE2", "JIRITSU_MOUNT"]
          and vendor[-1:] == ["STOP_SENSER"], stopped)
    # 2f. unmounted unit where JIRITSU_MOUNT 00 01 returns non-zero -> closing note warns /tmp/jiritsu may remain
    session, _m, senser = sim_run(files, expected, fault="unmountfail")
    note = closing_note(session)
    check("unmount failure closing note warns /tmp/jiritsu may remain",
          not session.results.get("stopped") and senser.mount_log == ["0000", "0001"]
          and "0x1000000e" in note and "/tmp/jiritsu may remain" in note, note)
    # 3. a required file differs -> all read, verdict NOT MATCHING
    bad = dict(files)
    orig = files[wire("/system/av-cam.bin")]
    bad[wire("/system/av-cam.bin")] = orig[:-1] + bytes([orig[-1] ^ 0xFF])
    session, _m, _s = sim_run(bad, expected)
    check("av-cam difference gives NOT MATCHING", session.results.get("verdict", "").startswith("NOT MATCHING"))
    # 4. av-cam too large for the service buffer -> NOT COMPARED, not NOT MATCHING; run goes on to the end
    session, _m, _s = sim_run(files, expected, {wire("/system/av-cam.bin"): 0x10000015})
    verdict = session.results.get("verdict", "")
    check("av-cam 'too large' gives CONFIRMED BY THE FILES THAT COULD BE READ",
          verdict.startswith("2.03 CONFIRMED BY THE FILES") and "too large" in verdict)
    check("  ... and every file is still asked for", len(session.results.get("files", [])) == len(FILES))
    # 5. 'too large' plus a real difference -> NOT MATCHING names both
    bad = dict(files)
    orig = files[wire("/usr/lib/libsencore.so")]
    bad[wire("/usr/lib/libsencore.so")] = orig[:-1] + bytes([orig[-1] ^ 0xFF])
    session, _m, _s = sim_run(bad, expected, {wire("/system/av-cam.bin"): 0x10000015})
    verdict = session.results.get("verdict", "")
    check("difference plus 'too large': NOT MATCHING, names both",
          verdict.startswith("NOT MATCHING: /usr/lib/libsencore.so") and "not compared: /system/av-cam.bin" in verdict)
    # 6. an optional file missing (camera status 0x10000006) -> run continues, verdict unaffected
    session, _m, _s = sim_run(files, expected, {wire("/setting/DmmConfig.bin"): 0x10000006})
    rows = session.results.get("files", [])
    check("missing optional file: run continues to the end", len(rows) == len(FILES))
    check("  ... recorded as missing, verdict still 2.03 CONFIRMED",
          any(r["path"] == "/setting/DmmConfig.bin" and r["status_name"].startswith("missing") for r in rows)
          and session.results.get("verdict", "").startswith("2.03 CONFIRMED:"))
    # 7. the guard refuses everything else
    for label, pfunc, data in (
            ("file write (0x4010)", c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, 0x4010) + b"\x00\xff\x00ab"),
            ("file delete (0x4012)", c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, 0x4012) + b"\x00\xff"),
            ("format (0x4003)", c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, 0x4003) + b"\x00"),
            ("memory-card mount (0x4002 01 00)", c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, 0x4002) + b"\x01\x00"),
            ("mount bad payload (0x4002 empty)", c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, 0x4002)),
            ("mount bad payload (0x4002 00)", c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, 0x4002) + b"\x00"),
            ("mount bad payload (0x4002 000000)", c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, 0x4002) + b"\x00\x00\x00"),
            ("Jiritsu start (0x4004)", c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, 0x4004) + b"\x00"),
            ("firmware update (0x4006)", c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, 0x4006) + b"\x00"),
            ("backup read (0x603/5)", c.PFUNC_ADJUST, struct.pack("<HH", 0x0603, 0x0005) + b"\x01"),
            ("SET_FILE_PATH to an unlisted path", c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, 0x400F) + b"\x00../../etc/passwd"),
            ("coprocessor debug group 0x60b", c.PFUNC_ADJUST, struct.pack("<HH", 0x060B, 0x0001) + b"\x00"),
            ("memory dump packet type 0xff03", 0xFF03, struct.pack("<HH", 0x0000, 0x0000) + b"\x00")):
        try:
            c.classify_service_packet(pfunc, data, RULES)
            check("guard refuses %s" % label, False, "was allowed")
        except c.GuardRefusal:
            check("guard refuses %s" % label, True)
    # 7b. stateful MountGuard refuses unmount without mount and double mount
    g = MountGuard.__new__(MountGuard)
    g.mounted, g.rules, g._mount_used, g._unmount_used = False, RULES, False, False
    try:
        g.send(c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, JIRITSU_MOUNT) + UNMOUNT_FORM)
        check("guard refuses unmount without this session's mount", False, "was allowed")
    except c.GuardRefusal:
        check("guard refuses unmount without this session's mount", True)
    g.mounted = True
    try:
        g.send(c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, JIRITSU_MOUNT) + MOUNT_FORM)
        check("guard refuses double mount in one session", False, "was allowed")
    except c.GuardRefusal:
        check("guard refuses double mount in one session", True)
    # 8. dry-run listing
    lines, _session = dry_run_lines()
    text = "\n".join(lines)
    check("dry run lists only listed paths", all(("SET_FILE_PATH: ../.." + p) in text for p, _r, _k in FILES))
    print("\n%d failed" % len(failures))
    return not failures


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--selftest", action="store_true")
    mode.add_argument("--list", action="store_true")
    mode.add_argument("--go", action="store_true")
    parser.add_argument("--firmware-shown", help="the version the camera's menu shows (must be 2.03)")
    args = parser.parse_args()

    if args.dry_run:
        lines, _session = dry_run_lines()
        print("Kit 1 would send, in this order (simulated camera):")
        print("\n".join(lines))
        return
    if args.selftest:
        sys.exit(0 if selftest() else 1)
    if args.list:
        c.use_pmca()
        session = c.Session("list", write=False, test=TEST)
        c.print_pnp(session, "now")
        try:
            msc, senser = s2.libusb_devices()
        except c.StopTest as exc:
            print(exc)
            return
        print("libusb sees: %d Sony mass-storage device(s) %s, %d Sony service device(s) %s"
              % (len(msc), ["%04x:%04x" % (d.idVendor, d.idProduct) for d in msc],
                 len(senser), ["%04x:%04x" % (d.idVendor, d.idProduct) for d in senser]))
        print("Nothing was sent to any device.")
        return
    if (args.firmware_shown or "").strip() != EXPECTED_FIRMWARE:
        raise SystemExit("This kit is for an %s on firmware %s only. Pass --firmware-shown with the version the "
                         "camera's menu shows (MENU > Setup > Version)." % (EXPECTED_MODEL, EXPECTED_FIRMWARE))
    with c.Session("check", test=TEST) as session:
        session.results.update(kit=KIT, firmware_shown_on_camera=args.firmware_shown)
        inner = s2.connect(session)
        model = (session.results.get("msc_inquiry") or {}).get("model")
        if model is not None:
            session.say("Mass-storage INQUIRY model text: %r" % model)
        try:
            s2.service_session(session, inner, lambda cam: body(session, cam, EXPECTED), RULES)
        finally:
            import time
            time.sleep(3)
            c.print_pnp(session, "after the stop request")
        print(closing_note(session))


if __name__ == "__main__":
    main()
