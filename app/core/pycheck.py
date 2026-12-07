"""Start-up check of the Python running the toolkit: version, build and CPU.

Its own module, using only the standard library, because it runs before the
rest of the toolkit is imported: on an unsupported Python those imports (or the
compiled parts of the bundled packages) would fail with a traceback instead of
a plain reason. Kept to syntax every Python 3 still parses.
"""
import os
import platform
import sys
import sysconfig


def _ver(parts) -> str:
    """(3, 11, 5) -> "3.11.5"."""
    return ".".join(str(p) for p in parts)


def range_problem(supported_min, supported_max, recommended_min) -> str:
    """Why the Python range settings in config.py cannot be used, or "" when they can.

    Checked before they are used: a malformed value used to crash menu D with
    IndexError, and a minimum above the maximum made it fetch only the running
    Python without a word. Each must be a tuple of 2 or 3 whole numbers in the
    same major version, with MIN <= RECOMMENDED <= MAX (by minor version).
    """
    named = (("PYTHON_SUPPORTED_MIN", supported_min), ("PYTHON_SUPPORTED_MAX", supported_max),
             ("PYTHON_RECOMMENDED_MIN", recommended_min))
    for name, value in named:
        if (not isinstance(value, tuple) or not 2 <= len(value) <= 3
                or not all(isinstance(p, int) and not isinstance(p, bool) and p >= 0 for p in value)):
            return f"{name} must be a tuple of 2 or 3 whole numbers, such as (3, 14); it is {value!r}."
    if len({supported_min[0], supported_max[0], recommended_min[0]}) != 1:
        return "PYTHON_SUPPORTED_MIN, PYTHON_RECOMMENDED_MIN and PYTHON_SUPPORTED_MAX must share one major version."
    if not supported_min[:2] <= recommended_min[:2] <= supported_max[:2]:
        return ("PYTHON_SUPPORTED_MIN <= PYTHON_RECOMMENDED_MIN <= PYTHON_SUPPORTED_MAX is required "
                f"(now {_ver(supported_min)}, {_ver(recommended_min)}, {_ver(supported_max)}).")
    return ""


def python_problems(version, *, gil_disabled, machine, is_64bit, is_windows, release,
                    supported_min, supported_max, recommended_min, openssl=""):
    """(errors, warnings) for this Python, as plain sentences. Pure, so every case is unit-tested.

    A release zip ships compiled packages for 64-bit x86 Windows and the
    standard (GIL) build of each supported version, so anything else cannot
    load them: an error. A git clone fetches its own packages with menu D, so
    there only a version below the floor (pysnmp's) is an error and the rest
    are warnings. Below recommended_min on Windows a warning names the OpenSSL
    the Controller connection will use.
    """
    errors, warnings = [], []
    need = f"{_ver(supported_min)} to {_ver(supported_max)}"
    have = _ver(version[:3])
    if tuple(version[:3]) < tuple(supported_min):
        errors.append(f"Python {have} is too old; the toolkit needs Python {need}.")
    elif tuple(version[:2]) > tuple(supported_max[:2]):
        text = f"Python {have} is newer than the toolkit supports ({need})."
        (errors if release else warnings).append(
            text + (" The bundled packages are not built for it." if release else ""))
    if gil_disabled:
        text = f"Python {have} is a free-threaded build (python{version[0]}.{version[1]}t)."
        (errors if release else warnings).append(
            text + (" The bundled packages need the standard build." if release else ""))
    if release and is_windows and (not is_64bit or machine.upper() not in ("AMD64", "X86_64")):
        bits = "64-bit" if is_64bit else "32-bit"
        errors.append(f"This is {bits} Python on {machine or 'an unknown CPU'}; "
                      "the release zip needs 64-bit Python for x64 (AMD64).")
    if (not errors and is_windows
            and tuple(version[:2]) < tuple(recommended_min[:2])):
        warnings.append(
            f"Python {have} on Windows gets no more fixed builds from python.org, and its "
            f"{openssl or 'OpenSSL'} is end of life; the Controller API connection uses it. "
            f"Use Python {_ver(recommended_min)} or newer.")
    return errors, warnings


def check_python(release: bool) -> None:
    """Print each problem; exit 1 (E22 for a bad range setting, E15 for this Python), before anything else is imported.

    Plain print, not core.utils.print_error: that module is not loaded yet, and
    on an unsupported Python it might not load at all.
    """
    import ssl

    from config import PYTHON_RECOMMENDED_MIN, PYTHON_SUPPORTED_MAX, PYTHON_SUPPORTED_MIN

    problem = range_problem(PYTHON_SUPPORTED_MIN, PYTHON_SUPPORTED_MAX, PYTHON_RECOMMENDED_MIN)
    if problem:
        print(f"ERROR E22: {problem}", file=sys.stderr)
        print("      Next: fix that setting in app/config.py and start again.", file=sys.stderr)
        sys.exit(1)
    errors, warnings = python_problems(
        tuple(sys.version_info[:3]),
        gil_disabled=bool(sysconfig.get_config_var("Py_GIL_DISABLED")),
        machine=platform.machine(),
        is_64bit=sys.maxsize > 2 ** 32,
        is_windows=os.name == "nt",
        release=release,
        supported_min=PYTHON_SUPPORTED_MIN,
        supported_max=PYTHON_SUPPORTED_MAX,
        recommended_min=PYTHON_RECOMMENDED_MIN,
        openssl=ssl.OPENSSL_VERSION,
    )
    # print(f"DEBUG python: {sys.version!r} errors={errors} warnings={warnings}")
    from core.screen import notice

    # Kept for the menu, which prints them under its header after clearing
    # (a scripted run prints them at once, see main._cli).
    for text in warnings:
        notice(text, standing=True)
    if errors:
        for text in errors:
            print(f"ERROR E15: {text}", file=sys.stderr)
        print(f"      Next: install 64-bit Python {_ver(PYTHON_SUPPORTED_MIN)} to "
              f"{_ver(PYTHON_SUPPORTED_MAX)} (standard build) and start the toolkit with it.",
              file=sys.stderr)
        sys.exit(1)
