"""Measure child CPU time separately from wall time for paired benchmarks."""

import os
import subprocess
import time

if os.name == "posix":
    import resource


def windows_fraction(process):
    # Read the completed child before Popen releases its handle. FILETIME
    # values for process lifetime and kernel/user work all use 100 ns ticks.
    import ctypes
    from ctypes import wintypes

    times = ctypes.WinDLL("kernel32", use_last_error=True).GetProcessTimes
    times.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    times.restype = wintypes.BOOL
    fields = [wintypes.FILETIME() for _ in range(4)]
    if not times(int(process._handle), *(ctypes.byref(field) for field in fields)):
        raise ctypes.WinError(ctypes.get_last_error())
    created, exited, kernel, user = [
        (field.dwHighDateTime << 32) | field.dwLowDateTime for field in fields
    ]
    if exited <= created:
        raise ValueError("Invalid child process lifetime")
    return (kernel + user) / (exited - created)


def measure(command):
    if os.name == "nt":
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as child:
            output, _ = child.communicate()
            if child.returncode:
                raise subprocess.CalledProcessError(child.returncode, command, output)
            return output, windows_fraction(child)
    start_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    output = subprocess.check_output(command, text=True)
    duration = time.monotonic() - start
    end_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
    used = end_cpu.ru_utime - start_cpu.ru_utime + end_cpu.ru_stime - start_cpu.ru_stime
    return output, used / duration
