"""DA Vibe Manager - a package manager for vibe-coded apps: change your apps with an AI that works in
a container, and keep them up to date."""

# First, before anything outside the standard library is imported by any entry point (the window, the
# browser, the command line): nothing can switch telemetry on, and telemetry code loaded before this ran
# stops the start (no_telemetry.py)
from . import no_telemetry

no_telemetry.seal()

__version__ = "0.1.0b23"
