"""One unsigned SDK build, capped at eight minutes of xcodebuild subprocess time."""
import os
import signal
import subprocess
import sys
import time

COMMAND = [
    "xcodebuild", "-project", "TamamiruCaptureTest.xcodeproj",
    "-scheme", "TamamiruCaptureTest", "-configuration", "Debug",
    "-sdk", "iphonesimulator", "-destination", "generic/platform=iOS Simulator",
    "-derivedDataPath", ".ci-derived",
    "CODE_SIGNING_ALLOWED=NO", "CODE_SIGNING_REQUIRED=NO", "DEVELOPMENT_TEAM=",
    "build",
]

def run_build(command, timeout_seconds=480):
    start = time.monotonic()
    process = subprocess.Popen(command, start_new_session=True)
    try:
        return process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        print("SDK_BUILD_TIMEOUT: no retry", flush=True)
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        return 124
    finally:
        print(f"SDK_BUILD_PROCESS_SECONDS={time.monotonic()-start:.3f}", flush=True)

if __name__ == "__main__":
    sys.exit(run_build(COMMAND))
