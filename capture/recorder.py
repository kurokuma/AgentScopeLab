import logging
import os
import re
import shutil
import signal
import subprocess
import time
from datetime import UTC, datetime
from uuid import UUID

from capture.config import CONTROL, MIB, RAW, Capture, read_json, write_json

LOG = logging.getLogger(__name__)
SEGMENT = re.compile(r"capture_(\d+)_[0-9]+\.pcapng")
STOP = False


def timestamp():
    return datetime.now(UTC).isoformat()


def status(session, data):
    write_json(session / "status.json", data)


def capture_files(directory):
    return sorted(
        (path for path in directory.iterdir() if SEGMENT.fullmatch(path.name)),
        key=lambda file: int(SEGMENT.fullmatch(file.name)[1]),
    )


def amount_written(files):
    total = 0
    for file in files:
        try:
            total += file.stat().st_size
        except FileNotFoundError:
            # dumpcap may rotate a ring segment between listing and stat.
            continue
    return total


def stop_process(process):
    if process.poll() is not None:
        return
    process.send_signal(signal.SIGINT)
    try:
        process.wait(timeout=4)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def archive(session, command, options, mode):
    interval = min(options.segment_mib * 1024, (options.max_mib * 1024) // 2)
    count = options.max_mib // options.segment_mib
    arguments = [
        "dumpcap", "-q", "-p", "-g", "-i", options.interface, "-f", options.bpf(),
        "-b", f"duration:{options.segment_seconds}", "-b", f"filesize:{interval}",
        "-w", str(session / "capture.pcapng"),
    ]
    if options.ring:
        arguments.extend(["-b", f"files:{count}"])
    metadata = {
        "state": "starting", "interface": options.interface, "observation_point": mode,
        "began_at": timestamp(), "clock": "capture_host_utc", "clock_offset_us": None,
        "kernel_drops": None, "expires_unix": None,
        "storage_limit_mib": options.max_mib, "minimum_free_mib": options.minimum_free_mib,
        "retention_hours": options.retention_hours, "free_at_open_mib": shutil.disk_usage(RAW).free // MIB,
    }
    status(session, metadata)
    reason = None
    if shutil.disk_usage(RAW).free < options.minimum_free_mib * MIB:
        reason = "insufficient_space"
    else:
        with (session / "dumpcap.log").open("wb") as diagnostic:
            process = subprocess.Popen(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=diagnostic)
            try:
                prune_after = time.monotonic() + 15
                heartbeat_after = time.monotonic() + 2
                while not STOP and process.poll() is None:
                    latest = read_json(command)
                    if not latest or latest.get("action") != "start":
                        break
                    if latest["until"] < time.time():
                        reason = "recorder_lease_expired"
                        break
                    files = capture_files(session)
                    if files and metadata["state"] == "starting":
                        metadata["state"] = "recording"
                        status(session, metadata)
                    if amount_written(files) >= options.max_mib * MIB:
                        reason = "session_capacity"
                        break
                    if shutil.disk_usage(RAW).free < options.minimum_free_mib * MIB:
                        reason = "insufficient_space"
                        break
                    if time.monotonic() >= prune_after:
                        prune_expired()
                        delete_requested()
                        prune_after = time.monotonic() + 15
                    if time.monotonic() >= heartbeat_after:
                        write_json(RAW / "recorder.json", {"at": time.time(), "observation_point": mode})
                        heartbeat_after = time.monotonic() + 2
                    time.sleep(0.15)
                if STOP:
                    reason = "recorder_shutdown"
                elif process.poll() is not None and process.returncode != 0:
                    reason = "dumpcap_failed"
            finally:
                stop_process(process)
        diagnostic_text = (session / "dumpcap.log").read_bytes()[-8192:]
        drops = re.findall(rb"(?:Packets dropped|dropped)\s*[:=]?\s*(\d+)", diagnostic_text, re.I)
        if drops:
            metadata["kernel_drops"] = int(drops[-1])

    files = capture_files(session)
    sequence_start = int(SEGMENT.fullmatch(files[0].name)[1]) if files else None
    metadata.update(
        state="closed" if files else "unavailable", reason=reason or (None if files else "no_capture_file"),
        ended_at=timestamp(), expires_unix=time.time() + options.retention_hours * 3600 if options.retention_hours else None,
        ring_overwritten=bool(options.ring and sequence_start is not None and sequence_start > 1),
        files=[{"name": file.name, "bytes": file.stat().st_size} for file in files],
    )
    status(session, metadata)


def finish_interrupted():
    for directory in RAW.iterdir():
        if not directory.is_dir():
            continue
        previous = read_json(directory / "status.json")
        if previous and previous.get("state") in ("starting", "recording"):
            files = capture_files(directory)
            status(directory, previous | {
                "state": "closed" if files else "unavailable", "reason": "recorder_restart",
                "ended_at": timestamp(), "expires_unix": time.time() + previous["retention_hours"] * 3600 if previous.get("retention_hours") else None,
                "files": [{"name": file.name, "bytes": file.stat().st_size} for file in files],
            })


def prune_expired():
    for directory in RAW.iterdir():
        if not directory.is_dir():
            continue
        previous = read_json(directory / "status.json")
        if not previous or previous.get("state") != "closed" or not previous.get("expires_unix"):
            continue
        if previous["expires_unix"] <= time.time():
            for file in capture_files(directory):
                file.unlink(missing_ok=True)
            status(directory, previous | {"state": "expired"})


def delete_requested():
    """Empty the folders of deleted sessions. The remaining status tells the indexer to drop its part."""
    for command in CONTROL.glob("*.json"):
        try:
            directory = RAW / str(UUID(command.stem))
        except ValueError:
            continue
        previous = read_json(directory / "status.json")
        if not previous or previous.get("state") in ("deleted", "starting", "recording"):
            continue
        if (read_json(command) or {}).get("action") != "delete":
            continue
        for file in directory.iterdir():
            if file.name != "status.json":
                file.unlink(missing_ok=True)
        status(directory, {"state": "deleted"})


def on_stop(_signum, _frame):
    global STOP
    STOP = True


def main():
    os.umask(0o027)
    signal.signal(signal.SIGTERM, on_stop)
    signal.signal(signal.SIGINT, on_stop)
    mode = os.environ.get("LAB_CAPTURE_MODE", "ingress_namespace")
    allowed = os.environ.get("LAB_CAPTURE_ALLOW", "127.0.0.1/32")
    finish_interrupted()
    while not STOP:
        write_json(RAW / "recorder.json", {"at": time.time(), "observation_point": mode})
        prune_expired()
        delete_requested()
        for command in CONTROL.glob("*.json"):
            try:
                identity = UUID(command.stem)
            except ValueError:
                continue
            session = RAW / str(identity)
            if session.exists():
                continue
            payload = read_json(command)
            if not payload or payload.get("action") != "start" or payload.get("until", 0) < time.time():
                continue
            session.mkdir(mode=0o750)
            try:
                options = Capture.model_validate(payload["options"])
                options.validate_scope(mode, allowed)
                archive(session, command, options, mode)
            except (OSError, ValueError):
                LOG.warning("Capture worker could not start or finalize a job")
                status(session, {"state": "unavailable", "reason": "recorder_error"})
            break
        time.sleep(0.25)


if __name__ == "__main__":
    main()
